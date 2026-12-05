import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { DEFAULT_PROVIDER, providerSettings } from '../src/domain.ts'
import {
  CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW,
  FAILOVER_FIRST_EVENT_SWITCH_MS,
  MAX_PREFILL_FIRST_EVENT_TIMEOUT_MS,
  MIN_EXPLICIT_CONTEXT_WINDOW,
  overflowHalveWindow,
  preserveExistingContextWindow,
  resolveCacheStrategy,
  resolveCacheWriteCostPerMtok,
  resolvePoolMinContextWindow,
  resolveProfileContextWindow,
  resolveProviderRuntimePolicy,
  resolveTurnTimeouts,
} from '../src/server/provider-runtime-policy.ts'
import {
  compactWireSessionKey,
  estimateCostUsd,
  formatCompactSessionKey,
} from '../src/server/runtime/llm/provider-core-options.ts'
import {
  applyPreLiveCacheBreakpoint,
  buildModelCompat,
} from '../src/server/runtime/llm/provider-core-stream.ts'
import { SseUsageAccumulator } from '../src/server/runtime/llm/provider-stream-usage.ts'
import {
  disposeRunTokenTelemetry,
  getRunTokenTelemetrySummary,
  recordProviderUsageTelemetry,
  recordToolResultSizeTelemetry,
  recordTurnContext,
} from '../src/server/runtime/llm/token-telemetry.ts'

const FLASH = DEFAULT_PROVIDER.model

describe('model profile context windows', () => {
  test('explicit windows are honored for 32K / 128K / 200K / 1M profiles', () => {
    for (const window of [32_768, 128_000, 200_000, 1_048_576]) {
      const policy = resolveProviderRuntimePolicy(
        { model: 'custom/model', contextWindow: window, maxTokens: 8_192 },
        { env: {} },
      )
      assert.equal(policy.contextWindow, window)
      assert.equal(policy.contextBudget.effectiveContextWindow, window)
      const b = policy.contextBudget
      assert.ok(b.maxOutputTokens + b.inputBudget < window, `budget must fit inside ${window}`)
      assert.ok(b.compactToTokens < b.compactAtTokens && b.compactAtTokens < b.inputBudget)
      assert.ok(b.toolResultMaxBytes >= 4_096 && b.toolResultMaxBytes <= 65_536)
      assert.ok(b.prefixBudgetChars > 0 && b.prefixBudgetChars <= b.inputBudget * 4)
    }
  })

  test('unknown models without a window get the conservative 32K floor; only the Flash family inherits 1M', () => {
    assert.equal(
      resolveProfileContextWindow({ model: 'brand-new/model-x' }),
      CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW,
    )
    assert.equal(
      resolveProfileContextWindow({ model: 'llama3.1:8b' }),
      CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW,
    )
    assert.equal(resolveProfileContextWindow({}), CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW)
    assert.equal(resolveProfileContextWindow({ model: FLASH }), DEFAULT_PROVIDER.contextWindow)
    assert.equal(
      resolveProfileContextWindow({ model: 'deepseek-v4.1-flash' }),
      DEFAULT_PROVIDER.contextWindow,
    )
    assert.equal(
      resolveProviderRuntimePolicy({ model: 'opaque' }, { env: {} }).contextWindow,
      CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW,
    )
  })

  test('explicit small local windows down to 8_192 are accepted (schema + policy)', () => {
    assert.equal(resolveProfileContextWindow({ model: 'local', contextWindow: 8_192 }), 8_192)
    assert.equal(
      resolveProfileContextWindow({ model: 'local', contextWindow: 1_000 }),
      MIN_EXPLICIT_CONTEXT_WINDOW,
    )
    const base = {
      name: 'Local',
      endpoint: 'https://models.example.com/v1',
      protocol: 'chat-completions' as const,
      key: 'sk-test-12345678',
    }
    assert.equal(
      providerSettings.parse({ ...base, model: 'local-8k', contextWindow: 8_192 }).contextWindow,
      8_192,
    )
    assert.equal(
      providerSettings.safeParse({ ...base, model: 'local-4k', contextWindow: 4_096 }).success,
      false,
    )
    assert.equal(
      providerSettings.parse({ ...base, model: 'mystery-model' }).contextWindow,
      CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW,
    )
    assert.equal(
      providerSettings.parse({ ...base, model: FLASH }).contextWindow,
      DEFAULT_PROVIDER.contextWindow,
    )
  })

  test('same-model updates that omit contextWindow keep the stored window', () => {
    const existing = { model: 'anthropic/claude-x', contextWindow: 200_000 }
    const input: { model: string; contextWindow?: number } = { model: 'anthropic/claude-x' }
    assert.equal(preserveExistingContextWindow(input, existing).contextWindow, 200_000)
    assert.equal(
      preserveExistingContextWindow({ ...input, model: 'other' }, existing).contextWindow,
      undefined,
    )
    assert.equal(
      preserveExistingContextWindow({ ...input, contextWindow: 64_000 }, existing).contextWindow,
      64_000,
    )
  })

  test('pool-minimum window keeps every candidate budget (and frozen prefix) identical', () => {
    const pool = [
      { model: FLASH, contextWindow: 1_048_576, maxTokens: 16_384 },
      { model: 'anthropic/claude-x', contextWindow: 200_000, maxTokens: 16_384 },
    ]
    const poolMin = resolvePoolMinContextWindow(pool)
    assert.equal(poolMin, 200_000)
    const budgets = pool.map(
      p =>
        resolveProviderRuntimePolicy(p, { env: {}, poolMinContextWindow: poolMin }).contextBudget,
    )
    assert.deepEqual(budgets[0], budgets[1])
    assert.equal(budgets[0]!.effectiveContextWindow, 200_000)
    assert.equal(resolvePoolMinContextWindow([]), undefined)
  })

  test('overflowHalveWindow halves and floors at the minimum explicit window', () => {
    assert.equal(overflowHalveWindow(200_000), 100_000)
    assert.equal(overflowHalveWindow(10_000), MIN_EXPLICIT_CONTEXT_WINDOW)
  })

  test('unset thinking stays off for every role', () => {
    for (const role of ['fast', 'tactical', 'reasoning', 'any'] as const) {
      assert.equal(
        resolveProviderRuntimePolicy({ model: 'm' }, { env: {}, role }).thinkingLevel,
        'off',
      )
    }
  })
})

describe('prefill-aware turn timeouts', () => {
  const policy = resolveProviderRuntimePolicy(
    { model: 'm', thinkingLevel: 'off', roleAffinity: 'fast' },
    { env: {} },
  )

  test('fast-switch window applies with a backup and no prefill', () => {
    const t = resolveTurnTimeouts(policy, { hasBackup: true })
    assert.equal(
      t.firstEventTimeoutMs,
      Math.min(policy.firstEventTimeoutMs, FAILOVER_FIRST_EVENT_SWITCH_MS),
    )
    assert.equal(t.prefillAllowanceMs, 0)
  })

  test('a 150K-token uncached prefill extends first-event far past the 15s / 28s windows', () => {
    const t = resolveTurnTimeouts(policy, { hasBackup: true, uncachedPromptTokens: 150_000 })
    assert.ok(t.firstEventTimeoutMs >= 60_000, `got ${t.firstEventTimeoutMs}`)
    assert.ok(t.totalTimeoutMs >= t.firstEventTimeoutMs + t.idleTimeoutMs)
    const small = resolveTurnTimeouts(policy, { hasBackup: true, uncachedPromptTokens: 5_000 })
    assert.ok(small.firstEventTimeoutMs < t.firstEventTimeoutMs)
  })

  test('the prefill extension is capped', () => {
    const t = resolveTurnTimeouts(policy, { uncachedPromptTokens: 50_000_000 })
    assert.equal(
      t.firstEventTimeoutMs,
      Math.max(policy.firstEventTimeoutMs, MAX_PREFILL_FIRST_EVENT_TIMEOUT_MS),
    )
  })
})

describe('formatCompactSessionKey', () => {
  test('keys stay <= 48 chars and never collide across hunter / sibling_sweep workers', () => {
    const runId = 'run-' + 'x'.repeat(60)
    const assetId = '3f2b8c1e-7d44-4a8e-9b2e-0f1a2b3c4d5e'
    const keys = new Set<string>()
    for (let i = 1; i <= 25; i++) {
      for (const branch of [`hunter-${i}`, `sibling_sweep-${i}`]) {
        const key = formatCompactSessionKey(runId, assetId, branch)
        assert.ok(key.length <= 48, `${key} is ${key.length} chars`)
        assert.match(key, /^kovo:[0-9a-f]{12}:v9:[^:]+:[^:]+$/)
        keys.add(key)
      }
    }
    assert.equal(keys.size, 50)
  })

  test('long or unsafe worker ids are digested without collisions', () => {
    const a = formatCompactSessionKey('r', 'a', 'very-long-worker-name-aaaaaaaaaaaa-1')
    const b = formatCompactSessionKey('r', 'a', 'very-long-worker-name-aaaaaaaaaaaa-2')
    const c = formatCompactSessionKey('r', 'a', 'x y')
    const d = formatCompactSessionKey('r', 'a', 'x_y')
    assert.notEqual(a, b)
    assert.notEqual(c, d)
    for (const key of [a, b, c, d]) assert.ok(key.length <= 48)
  })
})

describe('compactWireSessionKey', () => {
  test('short keys (sim servers / cassettes) pass through unchanged', () => {
    for (const key of [
      'kovo:run_abc:v9:asset_synth_0',
      'kovo:run-400-test:chain-planner',
      undefined,
    ]) {
      assert.equal(compactWireSessionKey(key), key)
    }
  })

  test('long production v9 keys compact without collisions across workers', () => {
    const run = '0b8f4c2e-1111-4a8e-9b2e-0f1a2b3c4d5e'
    const asset = '3f2b8c1e-7d44-4a8e-9b2e-0f1a2b3c4d5e'
    const keys = new Set<string>()
    for (let i = 1; i <= 25; i++) {
      for (const branch of [`hunter-${i}`, `sibling_sweep-${i}`]) {
        const key = compactWireSessionKey(`kovo:${run}:v9:${asset}:${branch}`)!
        assert.equal(key, formatCompactSessionKey(run, asset, branch))
        keys.add(key)
      }
    }
    assert.equal(keys.size, 50)
  })

  test('other long keys stay within the 64-char clamp and keep a distinguishing digest', () => {
    const a = compactWireSessionKey('x'.repeat(80) + '-1')!
    const b = compactWireSessionKey('x'.repeat(80) + '-2')!
    assert.equal(a.length, 64)
    assert.notEqual(a, b)
  })
})

describe('buildModelCompat / cache strategy', () => {
  test('Anthropic Messages direct uses explicit ephemeral breakpoints', () => {
    const settings = {
      endpoint: 'https://api.anthropic.com/v1',
      protocol: 'messages' as const,
      model: 'claude-x',
    }
    assert.equal(resolveCacheStrategy(settings), 'anthropic_ephemeral')
    const compat = buildModelCompat(settings)
    assert.equal(compat.cacheControlFormat, 'anthropic')
    assert.equal(compat.supportsCacheControlOnTools, true)
    assert.equal(compat.promptCacheKeyMode, 'enabled')
  })

  test('OpenRouter Claude / Gemini pass explicit breakpoints through', () => {
    for (const model of ['anthropic/claude-sonnet-4.5', 'google/gemini-x']) {
      const settings = {
        endpoint: 'https://openrouter.ai/api/v1',
        protocol: 'chat-completions' as const,
        model,
      }
      assert.equal(resolveCacheStrategy(settings), 'openrouter_anthropic')
      const compat = buildModelCompat(settings)
      assert.equal(compat.cacheControlFormat, 'anthropic')
      assert.equal(compat.sessionAffinityFormat, 'openrouter')
    }
  })

  test('OpenRouter DeepSeek keeps implicit prefix caching (no cache_control)', () => {
    const settings = {
      endpoint: 'https://openrouter.ai/api/v1',
      protocol: 'responses' as const,
      model: FLASH,
    }
    assert.equal(resolveCacheStrategy(settings), 'implicit_prefix')
    const compat = buildModelCompat(settings)
    assert.equal(compat.cacheControlFormat, undefined)
    assert.equal(compat.promptCacheKeyMode, 'enabled')
    assert.equal(compat.sendSessionAffinityHeaders, true)
  })

  test('local loopback vLLM disables cache keys + affinity headers and uses max_tokens', () => {
    for (const endpoint of ['http://127.0.0.1:8000/v1', 'http://localhost:11434/v1']) {
      const settings = { endpoint, protocol: 'chat-completions' as const, model: 'qwen' }
      assert.equal(resolveCacheStrategy(settings), 'disabled')
      const compat = buildModelCompat(settings)
      assert.equal(compat.promptCacheKeyMode, 'disabled')
      assert.equal(compat.sendSessionAffinityHeaders, false)
      assert.equal(compat.maxTokensField, 'max_tokens')
      assert.equal(compat.cacheControlFormat, undefined)
    }
  })

  test('runtime policy exposes the same cache strategy', () => {
    const policy = resolveProviderRuntimePolicy(
      { endpoint: 'https://api.anthropic.com/v1', protocol: 'messages', model: 'c' },
      { env: {} },
    )
    assert.equal(policy.cacheStrategy, 'anthropic_ephemeral')
  })
})

describe('applyPreLiveCacheBreakpoint', () => {
  const cc = { type: 'ephemeral' }
  test('moves the breakpoint from a trailing live blackboard onto the last memorized turn', () => {
    const messages = [
      { role: 'system', content: [{ type: 'text', text: 'sys', cache_control: cc }] },
      { role: 'user', content: 'task' },
      { role: 'assistant', content: [{ type: 'text', text: 'ok' }] },
      {
        role: 'user',
        content: [{ type: 'text', text: 'Live blackboard (turn 3):\n...', cache_control: cc }],
      },
    ]
    applyPreLiveCacheBreakpoint(messages)
    assert.equal('cache_control' in (messages[3]!.content as Record<string, unknown>[])[0]!, false)
    assert.deepEqual((messages[2]!.content as Record<string, unknown>[])[0]!.cache_control, cc)
    assert.deepEqual((messages[0]!.content as Record<string, unknown>[])[0]!.cache_control, cc)
  })

  test('string content on the previous turn is upgraded to a text block carrying the breakpoint', () => {
    const messages = [
      { role: 'user', content: 'task' as unknown },
      {
        role: 'user',
        content: [
          { type: 'text', text: 'Live blackboard (turn 1):', cache_control: cc },
        ] as unknown,
      },
    ]
    applyPreLiveCacheBreakpoint(messages)
    assert.deepEqual(messages[0]!.content, [{ type: 'text', text: 'task', cache_control: cc }])
  })

  test('no-op when the last message is not a live blackboard', () => {
    const messages = [
      { role: 'user', content: 'a' },
      { role: 'user', content: [{ type: 'text', text: 'regular', cache_control: cc }] },
    ]
    const before = JSON.stringify(messages)
    applyPreLiveCacheBreakpoint(messages)
    assert.equal(JSON.stringify(messages), before)
  })
})

describe('SseUsageAccumulator cache-write accounting', () => {
  test('Anthropic cache_creation_input_tokens are added to total input and reported separately', () => {
    const acc = new SseUsageAccumulator()
    acc.feedData({
      type: 'message_start',
      message: {
        usage: {
          input_tokens: 100,
          cache_read_input_tokens: 5_000,
          cache_creation_input_tokens: 2_000,
          output_tokens: 1,
        },
      },
    })
    acc.feedData({ type: 'message_delta', usage: { output_tokens: 300 } })
    assert.deepEqual(acc.snapshot('messages'), {
      inputTokens: 7_100,
      cachedInputTokens: 5_000,
      cacheWriteInputTokens: 2_000,
      outputTokens: 300,
    })
  })

  test('cache-write-only first turn is counted', () => {
    const acc = new SseUsageAccumulator()
    acc.feedData({
      type: 'message_start',
      message: { usage: { input_tokens: 10, cache_creation_input_tokens: 9_000 } },
    })
    const snap = acc.snapshot('messages')
    assert.equal(snap.inputTokens, 9_010)
    assert.equal(snap.cacheWriteInputTokens, 9_000)
    assert.equal(snap.cachedInputTokens, 0)
    const noWrites = new SseUsageAccumulator()
    noWrites.feedData({
      type: 'response.completed',
      response: { usage: { input_tokens: 10, output_tokens: 2 } },
    })
    assert.equal(
      'cacheWriteInputTokens' in noWrites.snapshot('responses'),
      false,
      'shape stays unchanged without cache writes',
    )
  })

  test('OpenAI-shaped relays report cache writes inside the inclusive prompt count', () => {
    const acc = new SseUsageAccumulator()
    acc.feedData({
      choices: [],
      usage: {
        prompt_tokens: 10_000,
        completion_tokens: 50,
        prompt_tokens_details: { cached_tokens: 6_000, cache_write_tokens: 3_000 },
      },
    })
    assert.deepEqual(acc.snapshot('chat-completions'), {
      inputTokens: 10_000,
      cachedInputTokens: 6_000,
      cacheWriteInputTokens: 3_000,
      outputTokens: 50,
    })
  })

  test('cache writes bill at 1.25x input unless an explicit rate is set', () => {
    const profile = {
      endpoint: 'https://api.anthropic.com/v1',
      model: 'claude-x',
      protocol: 'messages' as const,
      key: 'k',
      inputCostPerMtok: 3,
      cachedInputCostPerMtok: 0.3,
      outputCostPerMtok: 15,
    }
    const cost = estimateCostUsd(profile, 1_000_000, 0, 0, 1_000_000)
    assert.ok(Math.abs(cost - 3.75) < 1e-9, `got ${cost}`)
    const mixed = estimateCostUsd(profile, 3_000_000, 0, 1_000_000, 1_000_000)
    assert.ok(Math.abs(mixed - (3 + 0.3 + 3.75)) < 1e-9, `got ${mixed}`)
    assert.equal(
      resolveCacheWriteCostPerMtok({ cacheWriteCostPerMtok: 6 }, { inputCostPerMtok: 3 }),
      6,
    )
    assert.equal(resolveCacheWriteCostPerMtok(undefined, { inputCostPerMtok: 4 }), 5)
  })
})

describe('per-turn context and tool-byte telemetry', () => {
  test('recordTurnContext fills quartile buckets with latency + cache stats', () => {
    const runId = 'telemetry-turn-context-run'
    try {
      recordTurnContext({
        runId,
        workerId: 'hunter-1',
        turn: 1,
        inputTokens: 40_000,
        cachedInputTokens: 30_000,
        ttftMs: 1_000,
        elapsedMs: 4_000,
      })
      recordTurnContext({
        runId,
        workerId: 'hunter-1',
        turn: 2,
        inputTokens: 50_000,
        cachedInputTokens: 45_000,
        ttftMs: 3_000,
        elapsedMs: 6_000,
      })
      recordTurnContext({
        runId,
        workerId: 'hunter-2',
        turn: 9,
        inputTokens: 150_000,
        cachedInputTokens: 0,
        cacheWriteInputTokens: 140_000,
        folded: true,
        prefixReuseBytes: 1_234,
        ttftMs: 20_000,
      })
      recordTurnContext({ runId, inputTokens: 300_000, cachedInputTokens: 290_000 })
      const tc = getRunTokenTelemetrySummary(runId).turnContext
      assert.equal(tc.turns, 4)
      assert.equal(tc.foldedTurns, 1)
      assert.equal(tc.prefixReuseBytes, 1_234)
      assert.equal(tc.maxInputTokens, 300_000)
      assert.equal(tc.buckets['0-64K'].turns, 2)
      assert.equal(tc.buckets['0-64K'].avgTtftMs, 2_000)
      assert.equal(tc.buckets['0-64K'].maxElapsedMs, 6_000)
      assert.ok(Math.abs(tc.buckets['0-64K'].cacheHitRate - 75_000 / 90_000) < 1e-9)
      assert.equal(tc.buckets['128-200K'].cacheWriteInputTokens, 140_000)
      assert.equal(tc.buckets['200-400K'].turns, 1)
      assert.equal(tc.buckets['64-128K'].turns, 0)
    } finally {
      disposeRunTokenTelemetry(runId)
    }
  })

  test('cacheWriteInputTokens and cacheHitRate surface in the run summary', () => {
    const runId = 'telemetry-cache-write-run'
    try {
      recordProviderUsageTelemetry({
        runId,
        inputTokens: 10_000,
        cachedInputTokens: 6_000,
        cacheWriteInputTokens: 3_000,
        outputTokens: 10,
      })
      const summary = getRunTokenTelemetrySummary(runId)
      assert.equal(summary.cacheWriteInputTokens, 3_000)
      assert.equal(summary.cacheHitRate, 0.6)
    } finally {
      disposeRunTokenTelemetry(runId)
    }
  })

  test('recordToolResultSizeTelemetry lights up topToolResultDrivers', () => {
    const runId = 'telemetry-tool-bytes-run'
    try {
      recordToolResultSizeTelemetry({ runId, toolName: 'http_send', bytes: 40_000 })
      recordToolResultSizeTelemetry({ runId, toolName: 'http_send', bytes: 20_000, spilled: true })
      recordToolResultSizeTelemetry({ runId, toolName: 'read_file', bytes: 5_000 })
      recordToolResultSizeTelemetry({ runId, toolName: '', bytes: 99 })
      const summary = getRunTokenTelemetrySummary(runId)
      assert.equal(summary.totalToolResultBytes, 65_000)
      assert.equal(summary.toolResultSpills, 1)
      assert.deepEqual(
        summary.topToolResultDrivers.map(d => d.toolName),
        ['http_send', 'read_file'],
      )
      assert.deepEqual(summary.toolResultBytesByTool.http_send, {
        calls: 2,
        bytes: 60_000,
        spilledCount: 1,
      })
    } finally {
      disposeRunTokenTelemetry(runId)
    }
  })

  test('empty summaries carry zeroed turn buckets', () => {
    const summary = getRunTokenTelemetrySummary('telemetry-never-seen')
    assert.equal(summary.cacheWriteInputTokens, 0)
    assert.equal(summary.turnContext.turns, 0)
    assert.equal(summary.turnContext.buckets['400K+'].turns, 0)
  })
})
