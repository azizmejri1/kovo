/**
 * Provider module split contract: `runtime/llm/provider.ts` stays the backward-compatible facade
 * over `provider-core-*.ts`, re-exporting the moved bindings by identity, and the facade-owned
 * `makeFetch` / `classifyProviderFailure` host still drives the single-provider, pool-failover, and
 * connection-test paths (stub `options.fetch` transport, no network, no LLM).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import * as errors from '../src/server/runtime/llm/provider-core-errors.ts'
import * as options from '../src/server/runtime/llm/provider-core-options.ts'
import * as toolArgs from '../src/server/runtime/llm/provider-core-tool-args.ts'
import * as facade from '../src/server/runtime/llm/provider.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const FACADE_VALUE_EXPORTS = [
  'BudgetExceededError',
  'ProviderFailureError',
  'ProviderRequestMutationError',
  'QuotaExhaustedError',
  'SseToolCallArgTracker',
  'TOOL_CALL_JSON_REPAIR_HINT',
  'classifyProviderFailure',
  'createTranscriptTokenEstimator',
  'defaultFirstEventTimeoutMs',
  'defaultIdleTimeoutMs',
  'defaultMaxCalls',
  'defaultMaxRequestBytes',
  'defaultMaxTransportRetries',
  'defaultTotalTimeoutMs',
  'estimateCostUsd',
  'estimateTranscriptTokens',
  'evaluateRoleProviderCircuit',
  'extractUsageFromSse',
  'isQuotaBody',
  'maxRequestBytesCeiling',
  'orderProfiles',
  'provider',
  'providerPool',
  'testProvider',
]

function makeProfile(id: string, port: number): ResolvedModelProfile {
  return {
    id,
    name: `Split fixture ${id}`,
    endpoint: `http://127.0.0.1:${port}/v1`,
    model: 'fixture-model',
    protocol: 'responses',
    key: `fixture-key-${id}`,
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 4096,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0.1,
    cachedInputCostPerMtok: 0.01,
    outputCostPerMtok: 0.2,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

function responsesTextStreamBody(text: string): string {
  const events: Record<string, unknown>[] = [
    { type: 'response.created', response: { id: 'resp_split', status: 'in_progress' } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: {
        type: 'message',
        id: 'msg_split',
        role: 'assistant',
        content: [],
        status: 'in_progress',
      },
    },
    { type: 'response.output_text.delta', output_index: 0, delta: text },
    {
      type: 'response.completed',
      response: {
        id: 'resp_split',
        status: 'completed',
        output: [
          {
            type: 'message',
            id: 'msg_split',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text }],
          },
        ],
        usage: { input_tokens: 100, output_tokens: 20 },
      },
    },
  ]
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

const sseResponse = (body: string) =>
  new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } })
const jsonError = (status: number, message: string) =>
  new Response(JSON.stringify({ error: { message } }), {
    status,
    headers: { 'content-type': 'application/json' },
  })

const stubTimeouts = { firstEventTimeoutMs: 2_000, idleTimeoutMs: 2_000, totalTimeoutMs: 5_000 }

test('provider facade keeps the full runtime export surface and re-exports moved bindings by identity', () => {
  const runtimeExports = Object.keys(facade).sort()
  assert.deepEqual(runtimeExports, [...FACADE_VALUE_EXPORTS].sort())

  for (const name of Object.keys(errors) as (keyof typeof errors)[]) {
    if (name in facade) assert.equal(facade[name as keyof typeof facade], errors[name], name)
  }
  for (const name of Object.keys(options) as (keyof typeof options)[]) {
    if (name in facade) assert.equal(facade[name as keyof typeof facade], options[name], name)
  }
  assert.equal(facade.SseToolCallArgTracker, toolArgs.SseToolCallArgTracker)
  assert.equal(facade.TOOL_CALL_JSON_REPAIR_HINT, toolArgs.TOOL_CALL_JSON_REPAIR_HINT)

  const quota = new facade.QuotaExhaustedError('quota', { emitted: false })
  assert.ok(quota instanceof facade.ProviderFailureError)
  assert.equal(quota.kind, 'quota')
  assert.equal(facade.classifyProviderFailure(quota), quota)
})

test('providerPool fails over to the next profile through the facade-owned transport host', async () => {
  const calls: string[] = []
  const primary = makeProfile('split-primary', 18181)
  const secondary = makeProfile('split-secondary', 18182)
  const { models, model } = facade.providerPool([primary, secondary], 'worker-investigation', {
    ...stubTimeouts,
    maxTransportRetries: 0,
    transportRetryBaseMs: 0,
    fetch: async url => {
      const target = String(url)
      calls.push(target)
      return target.includes(':18181/')
        ? jsonError(503, 'upstream unavailable')
        : sseResponse(responsesTextStreamBody('split-ok'))
    },
  })
  const stream = models.stream(model, {
    systemPrompt: 'Split contract probe.',
    messages: [{ role: 'user', content: 'Run check.', timestamp: Date.now() }],
    tools: [],
  })
  for await (const _event of stream) {
    // drain
  }
  const result = await stream.result()
  assert.equal(result.stopReason, 'stop')
  assert.deepEqual(
    result.content.filter(part => part.type === 'text').map(part => part.text),
    ['split-ok'],
  )
  assert.equal(calls.length, 2)
  assert.ok(calls[0].includes(':18181/') && calls[1].includes(':18182/'))
})

test('single provider and testProvider surface typed failures classified by the facade host', async () => {
  await assert.rejects(
    () =>
      facade.testProvider(makeProfile('split-quota', 18183), undefined, {
        fetch: async () => jsonError(402, 'Insufficient credits'),
      }),
    (err: unknown) => err instanceof facade.QuotaExhaustedError && err.kind === 'quota',
  )

  const { models, model } = facade.provider(
    makeProfile('split-auth', 18184),
    'worker-investigation',
    {
      ...stubTimeouts,
      maxTransportRetries: 0,
      fetch: async () => jsonError(401, 'invalid api key'),
    },
  )
  const stream = models.stream(model, {
    systemPrompt: 'Split contract probe.',
    messages: [{ role: 'user', content: 'Run check.', timestamp: Date.now() }],
    tools: [],
  })
  for await (const _event of stream) {
    // drain
  }
  const result = await stream.result()
  assert.equal(result.stopReason, 'error')
  const typed = facade.classifyProviderFailure(result.errorMessage ?? '', { status: 401 })
  assert.ok(typed instanceof facade.ProviderFailureError)
  assert.equal(typed.kind, 'auth')
})
