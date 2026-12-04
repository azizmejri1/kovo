/**
 * Provider reasoning-parameter capability: an OpenAI-compatible endpoint that rejects the reasoning knob
 * with HTTP 400 (`Unsupported parameter: 'reasoning.effort' is not supported with this model.`) is retried
 * ONCE without it, succeeds, and the `(endpoint, model)` pair is cached so later calls skip the 400.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import {
  isReasoningUnsupported,
  isUnsupportedReasoningParam400,
  reasoningUnsupportedRetryBody,
  stripReasoningParams,
  withReasoningCapability,
} from '../src/server/runtime/llm/reasoning-capability.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const AZURE_400 = JSON.stringify({ error: { message: "Unsupported parameter: 'reasoning.effort' is not supported with this model.", type: 'invalid_request_error', param: 'reasoning.effort', code: 'unsupported_parameter' } })
const CHAT_400 = JSON.stringify({ error: { message: "Unsupported parameter: 'reasoning_effort' is not supported with this model.", code: 'unsupported_parameter' } })

let portSeq = 18300
function makeProfile(overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    id: 'prof-reasoning', name: 'Reasoning Fixture', endpoint: `http://127.0.0.1:${portSeq++}/v1`, model: 'deepseek-fixture',
    protocol: 'responses', key: 'fixture-key-reasoning-1', enabled: true, priority: 100, contextWindow: 128_000, maxTokens: 4096,
    thinkingLevel: 'medium', roleAffinity: 'any', inputCostPerMtok: 0.1, cachedInputCostPerMtok: 0.01, outputCostPerMtok: 0.2,
    healthState: 'closed', cooldownUntil: null, lastError: null,
    ...overrides,
  }
}

function sse(events: Record<string, unknown>[]): string {
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

function responsesOk(text: string): Response {
  return new Response(sse([
    { type: 'response.created', response: { id: 'resp_1', status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { type: 'message', id: 'msg_1', role: 'assistant', content: [], status: 'in_progress' } },
    { type: 'response.output_text.delta', output_index: 0, delta: text },
    { type: 'response.completed', response: { id: 'resp_1', status: 'completed', output: [{ type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text }] }], usage: { input_tokens: 10, output_tokens: 2 } } },
  ]), { status: 200, headers: { 'content-type': 'text/event-stream' } })
}

function chatOk(text: string): Response {
  return new Response(sse([
    { id: 'c1', object: 'chat.completion.chunk', choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: null }] },
    { id: 'c1', object: 'chat.completion.chunk', choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage: { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 } },
  ]) + 'data: [DONE]\n\n', { status: 200, headers: { 'content-type': 'text/event-stream' } })
}

type Seen = { body: Record<string, unknown> }

/** Stub provider that 400s whenever a reasoning knob is present (Azure DeepSeek behavior). */
function rejectingReasoningFetch(seen: Seen[], opts: { protocol?: 'responses' | 'chat-completions'; alwaysFail?: boolean } = {}): typeof fetch {
  return (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
    seen.push({ body })
    const hasReasoning = 'reasoning' in body || 'reasoning_effort' in body
    if (hasReasoning || opts.alwaysFail) {
      return new Response(opts.protocol === 'chat-completions' ? CHAT_400 : AZURE_400, { status: 400, headers: { 'content-type': 'application/json' } })
    }
    return opts.protocol === 'chat-completions' ? chatOk('ok') : responsesOk('ok')
  }) as typeof fetch
}

async function runOnce(profile: ResolvedModelProfile, fetchImpl: typeof fetch) {
  const { models, model } = providerPool([profile], 'worker-investigation', {
    fetch: fetchImpl, maxTransportRetries: 0, transportRetryBaseMs: 0, firstEventTimeoutMs: 2_000, idleTimeoutMs: 2_000, totalTimeoutMs: 5_000,
  })
  const stream = models.stream(model, { systemPrompt: 'Reasoning capability probe.', messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }], tools: [] })
  for await (const _ev of stream) { /* drain */ }
  return stream.result()
}

test('responses: HTTP 400 unsupported reasoning.effort retries once without reasoning, succeeds, and caches the capability', async () => {
  const profile = makeProfile()
  const seen: Seen[] = []
  const first = await runOnce(profile, rejectingReasoningFetch(seen))
  assert.equal(first.stopReason, 'stop', `expected success, got ${first.stopReason}: ${first.errorMessage ?? ''}`)
  assert.equal(seen.length, 2, 'exactly one 400 round-trip followed by one stripped retry')
  assert.ok('reasoning' in seen[0]!.body, 'first attempt carries the reasoning knob')
  assert.equal('reasoning' in seen[1]!.body, false, 'retry drops reasoning')
  assert.equal(Array.isArray(seen[1]!.body.include) && (seen[1]!.body.include as string[]).some(e => e.startsWith('reasoning.')), false, 'retry drops reasoning.* include entries')
  assert.deepEqual(seen[1]!.body.input, seen[0]!.body.input, 'retry resends the exact same transcript')
  assert.equal(seen[1]!.body.model, seen[0]!.body.model)
  assert.equal(isReasoningUnsupported(profile), true)

  // Subsequent calls (new pool, same endpoint+model) never pay the 400 round-trip again.
  const second = await runOnce(profile, rejectingReasoningFetch(seen))
  assert.equal(second.stopReason, 'stop')
  assert.equal(seen.length, 3, 'cached capability: one request, no 400')
  assert.equal('reasoning' in seen[2]!.body, false)
})

test('capability cache is keyed per (endpoint, model): a different model on the same endpoint still sends reasoning', async () => {
  const profile = makeProfile()
  await runOnce(profile, rejectingReasoningFetch([]))
  assert.equal(isReasoningUnsupported(profile), true)
  const sibling = { ...profile, model: 'reasoning-capable-fixture' }
  assert.equal(isReasoningUnsupported(sibling), false)
  const seen: Seen[] = []
  const okFetch = (async (_u: string | URL | Request, init?: RequestInit) => { seen.push({ body: JSON.parse(String(init?.body)) }); return responsesOk('ok') }) as typeof fetch
  const res = await runOnce(sibling, okFetch)
  assert.equal(res.stopReason, 'stop')
  assert.equal(seen.length, 1)
  assert.ok('reasoning' in seen[0]!.body, 'capable model keeps its reasoning knob')
})

test('retry is bounded to one: a stripped request that still 400s surfaces the error without looping', async () => {
  const profile = makeProfile()
  const seen: Seen[] = []
  await assert.rejects(runOnce(profile, rejectingReasoningFetch(seen, { alwaysFail: true })), /HTTP 400/)
  assert.equal(seen.length, 2, 'original + exactly one stripped retry')
})

test('unrelated HTTP 400s are not retried and do not mark the pair unsupported', async () => {
  const profile = makeProfile()
  const seen: Seen[] = []
  const badRequest = (async (_u: string | URL | Request, init?: RequestInit) => {
    seen.push({ body: JSON.parse(String(init?.body)) })
    return new Response(JSON.stringify({ error: { message: "Invalid value for 'temperature'." } }), { status: 400, headers: { 'content-type': 'application/json' } })
  }) as typeof fetch
  await assert.rejects(runOnce(profile, badRequest), /HTTP 400/)
  assert.equal(seen.length, 1)
  assert.equal(isReasoningUnsupported(profile), false)
})

test('chat-completions: unsupported reasoning_effort is stripped and retried once', async () => {
  const profile = makeProfile({ protocol: 'chat-completions' })
  const seen: Seen[] = []
  const res = await runOnce(profile, rejectingReasoningFetch(seen, { protocol: 'chat-completions' }))
  assert.equal(res.stopReason, 'stop', `expected success, got ${res.stopReason}: ${res.errorMessage ?? ''}`)
  assert.ok('reasoning_effort' in seen[0]!.body, 'first attempt carries reasoning_effort')
  assert.equal(seen.length, 2)
  assert.equal('reasoning_effort' in seen[1]!.body || 'reasoning' in seen[1]!.body, false)
  assert.equal(isReasoningUnsupported(profile), true)
})

test('pure helpers: detector, stripper, and protocol scoping', () => {
  assert.equal(isUnsupportedReasoningParam400(AZURE_400), true)
  assert.equal(isUnsupportedReasoningParam400(CHAT_400), true)
  assert.equal(isUnsupportedReasoningParam400('{"error":{"message":"Unrecognized request argument supplied: reasoning"}}'), true)
  assert.equal(isUnsupportedReasoningParam400('{"error":{"message":"Invalid value for reasoning.effort: expected one of low, medium, high"}}'), false)
  assert.equal(isUnsupportedReasoningParam400('{"error":{"message":"context_length_exceeded"}}'), false)
  assert.equal(isUnsupportedReasoningParam400(''), false)

  const body = JSON.stringify({ model: 'm', input: [{ role: 'user', content: 'reasoning is great' }], reasoning: { effort: 'medium', summary: 'auto' }, include: ['reasoning.encrypted_content'], stream: true })
  const stripped = JSON.parse(stripReasoningParams(body)!) as Record<string, unknown>
  assert.deepEqual(stripped, { model: 'm', input: [{ role: 'user', content: 'reasoning is great' }], stream: true })
  assert.equal(stripReasoningParams(JSON.stringify({ model: 'm', input: [] })), null, 'nothing to strip -> no retry')
  assert.equal(stripReasoningParams('not json'), null)
  const keepInclude = JSON.parse(stripReasoningParams(JSON.stringify({ reasoning_effort: 'low', include: ['reasoning.x', 'file_search_call.results'] }))!) as Record<string, unknown>
  assert.deepEqual(keepInclude, { include: ['file_search_call.results'] })

  const messages = { endpoint: 'https://anthropic.example.invalid/v1', model: 'claude-x', protocol: 'messages' as const }
  assert.equal(reasoningUnsupportedRetryBody(messages, body, 400, AZURE_400), null, 'anthropic messages protocol is out of scope')
  assert.equal(isReasoningUnsupported(messages), false)
  const responsesSettings = { endpoint: 'https://helper.example.invalid/v1/', model: 'm', protocol: 'responses' as const }
  assert.equal(reasoningUnsupportedRetryBody(responsesSettings, body, 500, AZURE_400), null, 'only HTTP 400 qualifies')
  assert.equal(withReasoningCapability(responsesSettings, body), body, 'unknown pair is untouched')
  assert.notEqual(reasoningUnsupportedRetryBody(responsesSettings, body, 400, AZURE_400), null)
  assert.equal(isReasoningUnsupported({ ...responsesSettings, endpoint: 'https://HELPER.example.invalid/v1' }), true, 'endpoint key is normalized')
  assert.equal(JSON.parse(withReasoningCapability(responsesSettings, body)).reasoning, undefined)
})
