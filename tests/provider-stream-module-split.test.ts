/**
 * `runtime/llm/provider-stream.ts` is a facade over cohesive `provider-stream-*.ts` sub-modules. This
 * suite locks the facade's public surface (same runtime export names, same identities as the owning
 * sub-module) and smoke-checks the flows that cross module seams (outbound scrub -> integrity,
 * cross-frame inbound delta preparation -> stream sanitizer, usage observers, cooldown handoff).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import * as inbound from '../src/server/runtime/llm/provider-stream-inbound.ts'
import * as integrity from '../src/server/runtime/llm/provider-stream-integrity.ts'
import * as scrub from '../src/server/runtime/llm/provider-stream-scrub.ts'
import * as session from '../src/server/runtime/llm/provider-stream-session.ts'
import * as usage from '../src/server/runtime/llm/provider-stream-usage.ts'
import * as stream from '../src/server/runtime/llm/provider-stream.ts'
import type { NamedSecret } from '../src/server/redact.ts'

const FACADE_RUNTIME_EXPORTS = [
  'DEFAULT_NO_TOKEN_WATCHDOG_MS',
  'MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS',
  'REASONING_NO_TOKEN_WATCHDOG_MS',
  'SseUsageAccumulator',
  'applySessionAffinityHeaders',
  'collectChatCompletionsDeltaChars',
  'consumeProfileCooldownHandoff',
  'createProviderStreamTelemetry',
  'defaultStreamResponseLimit',
  'extractChatCompletionsToolCallDeltas',
  'maxStreamResponseLimit',
  'noteProfileCooldownHandoff',
  'redactExactSecrets',
  'redactProviderText',
  'resolveProfileNoTokenWatchdogMs',
  'resolveSecretSource',
  'sanitizeProviderStream',
  'sanitizeProviderValue',
  'scrubExactSecretsValue',
  'scrubOutboundProviderRequest',
  'verifyInboundProviderFrameIntegrity',
  'verifyOutboundProviderRequestIntegrity',
]

const providerKey = 'inert-split-provider-canary-k41'
const canary = 'inert-split-persona-canary-7730'
const secrets: NamedSecret[] = [{ value: canary, placeholder: '[persona:split:canary]' }]

function sseBody(events: Array<Record<string, unknown>>): ReadableStream<Uint8Array> {
  const text =
    events.map(event => 'data: ' + JSON.stringify(event) + '\n\n').join('') + 'data: [DONE]\n\n'
  const bytes = Buffer.from(text)
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (let offset = 0; offset < bytes.length; offset += 5) {
        controller.enqueue(bytes.subarray(offset, offset + 5))
      }
      controller.close()
    },
  })
}

describe('provider stream module split', () => {
  test('facade exposes exactly the pre-split runtime surface', () => {
    assert.deepEqual(Object.keys(stream).sort(), [...FACADE_RUNTIME_EXPORTS].sort())
  })

  test('facade re-exports share identity with the owning sub-module', () => {
    const owners: Array<[string, Record<string, unknown>]> = [
      ['provider-stream-scrub', scrub],
      ['provider-stream-integrity', integrity],
      ['provider-stream-inbound', inbound],
      ['provider-stream-usage', usage],
      ['provider-stream-session', session],
    ]
    const facade = stream as Record<string, unknown>
    let checked = 0
    for (const [label, mod] of owners) {
      for (const name of Object.keys(mod)) {
        if (!(name in facade)) continue
        assert.strictEqual(
          facade[name],
          mod[name],
          `${label}.${name} must be re-exported by reference`,
        )
        checked += 1
      }
    }
    assert.equal(checked, 10)
  })

  test('outbound scrub crosses the walker and integrity seams without touching protocol fields', () => {
    const payload = {
      model: 'inert-model',
      tool_choice: 'auto',
      input: [
        {
          type: 'message',
          role: 'user',
          content: [{ type: 'input_text', text: `note ${canary}` }],
        },
        {
          type: 'function_call',
          call_id: 'c1',
          name: 'probe',
          arguments: `{"v":"${providerKey}"}`,
        },
      ],
    }
    const scrubbed = stream.scrubOutboundProviderRequest(payload, providerKey, secrets)
    const wire = JSON.stringify(scrubbed)
    assert.ok(!wire.includes(canary) && !wire.includes(providerKey))
    assert.ok(wire.includes('[persona:split:canary]'))
    assert.equal(stream.verifyOutboundProviderRequestIntegrity(payload, scrubbed), null)
    assert.equal(
      stream.verifyOutboundProviderRequestIntegrity(payload, { ...scrubbed, model: 'other' }),
      'model',
    )
    const generic = { note: `see ${canary}`, nested: [providerKey] }
    const genericScrubbed = stream.scrubExactSecretsValue(generic, providerKey, secrets)
    assert.deepEqual(Object.keys(genericScrubbed as object), ['note', 'nested'])
    assert.ok(!JSON.stringify(genericScrubbed).includes(canary))
    assert.ok(!JSON.stringify(genericScrubbed).includes(providerKey))
    const untouched = { note: 'benign' }
    assert.strictEqual(stream.scrubExactSecretsValue(untouched, providerKey, secrets), untouched)
  })

  test('inbound stream joins split deltas across frames and feeds usage observers', async () => {
    const half = canary.length >> 1
    const events = [
      {
        type: 'response.output_text.delta',
        output_index: 0,
        delta: 'keep ' + canary.slice(0, half),
      },
      { type: 'response.output_text.delta', output_index: 0, delta: canary.slice(half) + ' done' },
      {
        type: 'response.completed',
        response: { status: 'completed', usage: { input_tokens: 12, output_tokens: 3 } },
      },
    ]
    const accumulator = new stream.SseUsageAccumulator()
    const safe = await new Response(
      stream.sanitizeProviderStream(sseBody(events), providerKey, 'responses', {
        secrets,
        onFrame: data => accumulator.feedData(data),
      }),
    ).text()
    const frames = safe
      .split('\n')
      .filter(line => line.startsWith('data: ') && line !== 'data: [DONE]')
      .map(line => JSON.parse(line.slice(6)) as { type: string; delta?: string })
    assert.deepEqual(
      frames.map(frame => frame.type),
      events.map(event => event.type),
    )
    assert.equal(frames[0]!.delta! + frames[1]!.delta!, 'keep [persona:split:canary] done')
    assert.ok(!safe.includes(canary))
    assert.deepEqual(accumulator.snapshot('responses'), {
      inputTokens: 12,
      cachedInputTokens: 0,
      outputTokens: 3,
    })
    assert.equal(
      accumulator.streamedDeltaCharsSnapshot(),
      events[0]!.delta!.length + events[1]!.delta!.length,
    )
  })

  test('session helpers keep affinity headers and one-shot cooldown handoffs', () => {
    const headers = new Headers({ 'x-existing': 'kept' })
    stream.applySessionAffinityHeaders(headers, {
      sessionId: ' s-1 ',
      headers: { 'x-existing': 'ignored', 'x-extra': 'added' },
    })
    assert.equal(headers.get('x-session-id'), 's-1')
    assert.equal(headers.get('x-existing'), 'kept')
    assert.equal(headers.get('x-extra'), 'added')

    const handoff = { retryAfterMs: 1_000, cooldownUntilMs: null, recordedAt: 5_000 }
    stream.noteProfileCooldownHandoff('split-profile', handoff)
    assert.deepEqual(stream.consumeProfileCooldownHandoff('split-profile', 6_000), handoff)
    assert.equal(stream.consumeProfileCooldownHandoff('split-profile', 6_000), null)
  })
})
