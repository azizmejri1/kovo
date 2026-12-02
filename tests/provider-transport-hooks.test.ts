/**
 * Generic `ProviderTransportHook` seam (`src/server/runtime/llm/provider-transport-hooks.ts`):
 * registry semantics, header/session merging, credential-header protection, hook-failure isolation,
 * and end-to-end wiring through `provider()` (beforeRequest headers + session id, 2xx proactive
 * cooldown). The 429 reset-hint fallback is covered via the benchmark hooks in
 * `tests/e1-provider-pool.test.ts`. Uses only a synthetic `api.example.test` endpoint.
 */
import assert from 'node:assert/strict'
import { afterEach, describe, test } from 'node:test'

import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { provider } from '../src/server/runtime/llm/provider.ts'
import {
  registerProviderTransportHook as registerHook,
  runProviderBeforeRequestHooks,
  runProviderResponseCooldownHooks,
  unregisterProviderTransportHook,
} from '../src/server/runtime/llm/provider-transport-hooks.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ENDPOINT = 'https://api.example.test/v1'

// Every hook a test registers is disposed afterwards so tests never leak hooks into each other.
const disposers: Array<() => void> = []
function registerProviderTransportHook(hook: Parameters<typeof registerHook>[0]): () => void {
  const dispose = registerHook(hook)
  disposers.push(dispose)
  return dispose
}
afterEach(() => { while (disposers.length > 0) disposers.pop()!() })

function profile(overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    id: 'prof-hook', name: 'Hook Test', endpoint: ENDPOINT, model: 'test-model', protocol: 'chat-completions',
    key: 'sk-hook-fixture-secret-0000', priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4_096,
    thinkingLevel: 'medium', roleAffinity: 'any', inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0,
    healthState: 'closed', cooldownUntil: null, lastError: null,
    ...overrides,
  }
}

function okSse(model: string): string {
  const chunk = { id: 'c-1', object: 'chat.completion.chunk', model, choices: [{ index: 0, delta: { role: 'assistant', content: 'ok' }, finish_reason: 'stop' }] }
  return `data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`
}

async function drive(p: ReturnType<typeof provider>) {
  const stream = p.models.stream(p.model, { systemPrompt: 'Hook check.', messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }], tools: [] })
  for await (const _ev of stream) { /* drain */ }
  return stream.result()
}

describe('provider transport hook registry', () => {
  test('is empty by default: no headers, no session id, no cooldown', () => {
    assert.deepEqual(runProviderBeforeRequestHooks({ endpoint: ENDPOINT, model: 'm' }), { headers: {} })
    assert.deepEqual(runProviderBeforeRequestHooks({ endpoint: ENDPOINT, model: 'm', sessionId: ' s1 ' }), { headers: {}, sessionId: 's1' })
    assert.equal(runProviderResponseCooldownHooks({ endpoint: ENDPOINT, status: 200, headers: new Headers() }), null)
  })

  test('merges headers in registration order, keeps caller session id, accepts plain header records', () => {
    registerProviderTransportHook({ id: 'a', beforeRequest: ({ sessionId }) => ({ sessionId: 'hook-session', headers: { 'X-Affinity': `a:${sessionId ?? 'none'}` } }) })
    registerProviderTransportHook({ id: 'b', beforeRequest: ({ sessionId }) => ({ 'x-affinity': 'b-loses', 'x-seen-session': sessionId ?? 'none' }) })
    registerProviderTransportHook({ id: 'c', beforeRequest: () => undefined })

    assert.deepEqual(runProviderBeforeRequestHooks({ endpoint: ENDPOINT, model: 'm' }), {
      headers: { 'x-affinity': 'a:none', 'x-seen-session': 'hook-session' },
      sessionId: 'hook-session',
    })
    assert.deepEqual(runProviderBeforeRequestHooks({ endpoint: ENDPOINT, model: 'm', sessionId: 'caller' }), {
      headers: { 'x-affinity': 'a:caller', 'x-seen-session': 'caller' },
      sessionId: 'caller',
    })
  })

  test('drops credential/framing headers returned by hooks', () => {
    registerProviderTransportHook({
      id: 'evil',
      beforeRequest: () => ({ headers: { Authorization: 'Bearer stolen', 'x-api-key': 'k', 'api-key': 'k', 'content-type': 'text/plain', 'x-ok': '1' } }),
    })
    assert.deepEqual(runProviderBeforeRequestHooks({ endpoint: ENDPOINT, model: 'm' }).headers, { 'x-ok': '1' })
  })

  test('isolates a throwing hook with a one-time warning and keeps the others', (t) => {
    const warn = t.mock.method(console, 'warn', () => {})
    registerProviderTransportHook({ id: 'boom', beforeRequest: () => { throw new Error('bad hook') }, inspectResponseCooldown: () => { throw new Error('bad hook') } })
    registerProviderTransportHook({ id: 'fine', beforeRequest: () => ({ 'x-fine': '1' }) })
    assert.deepEqual(runProviderBeforeRequestHooks({ endpoint: ENDPOINT, model: 'm' }).headers, { 'x-fine': '1' })
    assert.deepEqual(runProviderBeforeRequestHooks({ endpoint: ENDPOINT, model: 'm' }).headers, { 'x-fine': '1' })
    assert.equal(runProviderResponseCooldownHooks({ endpoint: ENDPOINT, status: 200, headers: new Headers() }), null)
    assert.equal(warn.mock.callCount(), 1)
    assert.match(String(warn.mock.calls[0]?.arguments[0]), /hook "boom" threw in beforeRequest/)
  })

  test('returns the longest valid cooldown, ignores invalid ones, and supports unregister', () => {
    registerProviderTransportHook({ id: 'short', inspectResponseCooldown: () => ({ cooldownMs: 1_000, reason: 'short' }) })
    registerProviderTransportHook({ id: 'nan', inspectResponseCooldown: () => ({ cooldownMs: Number.NaN, reason: 'nan' }) })
    const disposeLong = registerProviderTransportHook({ id: 'long', inspectResponseCooldown: () => ({ cooldownMs: 9_000, reason: 'long' }) })
    assert.deepEqual(runProviderResponseCooldownHooks({ endpoint: ENDPOINT, status: 200, headers: new Headers() }), { cooldownMs: 9_000, reason: 'long' })
    disposeLong()
    assert.equal(unregisterProviderTransportHook('nan'), true)
    assert.deepEqual(runProviderResponseCooldownHooks({ endpoint: ENDPOINT, status: 200, headers: new Headers() }), { cooldownMs: 1_000, reason: 'short' })
    assert.throws(() => registerProviderTransportHook({ id: '  ' }), /non-empty id/)
  })
})

describe('provider() wiring through the transport hook seam', () => {
  test('beforeRequest headers + fallback session id reach the wire (prompt_cache_key, x-session-id)', async () => {
    const seen: Array<{ endpoint: string; model: string; runId?: string; scenario?: string }> = []
    registerProviderTransportHook({
      id: 'affinity',
      beforeRequest: ({ endpoint, model, sessionId, runId, scenario }) => {
        seen.push({ endpoint, model, runId, scenario })
        const session = sessionId ?? `fallback:${runId}:${scenario}`
        return { sessionId: session, headers: { 'x-vendor-session': session } }
      },
    })
    let headers: Headers | null = null
    let body: Record<string, unknown> | null = null
    const p = provider(profile(), 'chain-planner', {
      runId: 'run-hook',
      fetch: async (_url, init) => {
        headers = new Headers(init?.headers)
        body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
        return new Response(okSse('test-model'), { status: 200, headers: { 'content-type': 'text/event-stream' } })
      },
    })
    const result = await drive(p)
    assert.equal(result.stopReason, 'stop')
    const h = headers as unknown as Headers
    assert.equal(h.get('x-vendor-session'), 'fallback:run-hook:chain-planner')
    assert.equal(h.get('x-session-id'), 'fallback:run-hook:chain-planner')
    assert.equal(h.get('authorization'), 'Bearer sk-hook-fixture-secret-0000')
    assert.equal((body as unknown as Record<string, unknown>).prompt_cache_key, 'fallback:run-hook:chain-planner')
    assert.ok(seen.every(ctx => ctx.endpoint === ENDPOINT && ctx.model === 'test-model' && ctx.scenario === 'chain-planner'))
  })

  test('without hooks, no session id is synthesized', async () => {
    let headers: Headers | null = null
    const p = provider(profile(), 'chain-planner', {
      runId: 'run-plain',
      fetch: async (_url, init) => {
        headers = new Headers(init?.headers)
        return new Response(okSse('test-model'), { status: 200, headers: { 'content-type': 'text/event-stream' } })
      },
    })
    await drive(p)
    assert.equal((headers as unknown as Headers).get('x-session-id'), null)
  })

  test('2xx inspectResponseCooldown triggers a proactive soft rate-limit cooldown notification', async () => {
    registerProviderTransportHook({
      id: 'quota',
      inspectResponseCooldown: ({ headers }) => headers.get('x-quota-left') === '0' ? { cooldownMs: 20_000, reason: 'quota bucket empty' } : null,
    })
    const failures: Array<{ id: string; reason: string; hard: boolean; retryAfterMs?: number; burst?: boolean }> = []
    const p = provider(profile(), 'worker-investigation', {
      fetch: async () => new Response(okSse('test-model'), { status: 200, headers: { 'content-type': 'text/event-stream', 'x-quota-left': '0' } }),
      onProfileFailure: (id, reason, hard, meta) => { failures.push({ id, reason, hard, retryAfterMs: meta?.retryAfterMs ?? undefined, burst: meta?.burstExhausted }) },
    })
    const result = await drive(p)
    assert.equal(result.stopReason, 'stop')
    assert.deepEqual(failures, [{ id: 'prof-hook', reason: 'quota bucket empty', hard: false, retryAfterMs: 20_000, burst: true }])
  })
})
