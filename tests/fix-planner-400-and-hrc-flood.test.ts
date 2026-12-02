/**
 * Regression suite for Stream G (`agents/fix-planner-400-and-hrc-flood`):
 *   1a. `x-opencode-session` fallback (internal benchmark `ProviderTransportHook`, registered from
 *       `scripts/lib/benchmark-provider-hooks.ts`) & redacted HTTP 400 diagnostic preservation in `provider.ts`.
 *   1b. Planner lone-surrogate/control-char sanitization and compacted-context retry snapshot in `llm-planner.ts`.
 *   2a. Single-route HRC (`High-risk route coverage`) multi-trial exclusion.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import { registerBenchmarkProviderHooks } from '../scripts/lib/benchmark-provider-hooks.ts'
import { buildWorldGraphSnapshot } from '../src/server/discovery/graph/world-graph.ts'
import {
  compactWorldGraphForRetry,
  plannerMessages,
  sanitizePlannerText,
} from '../src/server/llm-planner.ts'
import { planMultiTrialExpansion } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { provider, providerPool } from '../src/server/runtime/llm/provider.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN_A = 'https://api.service.example.invalid'
const ORIGIN_B = 'https://edge.service.example.invalid'

function chatSse(text: string, model = 'mock-model'): string {
  const chunk = {
    id: 'chatcmpl-1',
    object: 'chat.completion.chunk',
    model,
    choices: [{ index: 0, delta: { role: 'assistant', content: text }, finish_reason: 'stop' }],
    usage: { prompt_tokens: 40, completion_tokens: 20, total_tokens: 60 },
  }
  return `data: ${JSON.stringify(chunk)}\n\ndata: [DONE]\n\n`
}

function mockProfile(endpoint: string, overrides: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile {
  return {
    id: overrides.id ?? 'prof-mock-1',
    name: overrides.name ?? 'Mock Chat Profile',
    endpoint,
    model: overrides.model ?? 'mock-model',
    protocol: overrides.protocol ?? 'chat-completions',
    key: overrides.key ?? 'sk-test-secret-key-999999',
    priority: overrides.priority ?? 200,
    enabled: overrides.enabled ?? true,
    contextWindow: overrides.contextWindow ?? 128_000,
    maxTokens: overrides.maxTokens ?? 16_384,
    thinkingLevel: overrides.thinkingLevel ?? 'medium',
    roleAffinity: overrides.roleAffinity ?? 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: overrides.healthState ?? 'closed',
    cooldownUntil: overrides.cooldownUntil ?? null,
    lastError: overrides.lastError ?? null,
  }
}

test('Fix 1a: benchmark transport hook synthesizes fallback x-opencode-session on opencode.ai and provider preserves redacted HTTP 400 detail', async (t: TestContext) => {
  t.after(registerBenchmarkProviderHooks())
  const opencodeProfile = mockProfile('https://opencode.ai/inference/go/openai/v1', {
    id: 'prof-oc',
    name: 'OpenCode Go Test',
    model: 'deepseek-v4.1-flash',
    key: 'sk-opencode-secret-abc123456',
  })
  let capturedHeaders: Headers | null = null
  let capturedBody: Record<string, unknown> | null = null

  const { models, model } = providerPool([opencodeProfile], 'chain-planner', {
    runId: 'run-400-test',
    fetch: async (_url, init) => {
      capturedHeaders = new Headers(init?.headers)
      capturedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
      return new Response(chatSse('{"ok":true}', opencodeProfile.model), {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      })
    },
  })
  const stream = models.stream(model, {
    systemPrompt: 'Planner test.',
    messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
    tools: [],
  })
  for await (const _ev of stream) { /* drain */ }
  await stream.result()

  assert.ok(capturedHeaders !== null && capturedBody !== null)
  const hdrs = capturedHeaders as Headers
  const body = capturedBody as Record<string, unknown>
  assert.equal(hdrs.get('x-opencode-session'), 'kovo:run-400-test:chain-planner', 'opencode.ai always gets fallback x-opencode-session')
  assert.equal(hdrs.get('x-session-id'), 'kovo:run-400-test:chain-planner')
  assert.equal(body.prompt_cache_key, 'kovo:run-400-test:chain-planner')

  // HTTP 400 preserves concise redacted diagnostic detail (and never leaks the API key)
  const errProvider = provider(opencodeProfile, 'chain-planner', {
    runId: 'run-400-err',
    fetch: async () => new Response(
      JSON.stringify({
        type: 'error',
        error: {
          type: 'MissingSessionID',
          message: `Request is missing x-opencode-session for key ${opencodeProfile.key}`,
        },
      }),
      { status: 400, headers: { 'content-type': 'application/json' } },
    ),
  })
  const errStream = errProvider.models.stream(errProvider.model, {
    systemPrompt: 'Test.',
    messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
    tools: [],
  })
  for await (const _ev of errStream) { /* drain */ }
  const errRes = await errStream.result()
  assert.equal(errRes.stopReason, 'error')
  assert.match(errRes.errorMessage ?? '', /HTTP 400: Request is missing x-opencode-session/)
  assert.ok(!(errRes.errorMessage ?? '').includes(opencodeProfile.key), 'provider API key must stay redacted in 400 diagnostic')
})

test('Fix 1b: llm-planner sanitizes lone surrogates/control bytes and compacts the retry snapshot', () => {
  // Sanitization strips lone surrogates and ASCII control characters while preserving valid pairs/newlines
  const dirty = `hello\uD800world\uDC00\x00\x07\x1bline2\n\tok\uD83D\uDE80`
  const cleaned = sanitizePlannerText(dirty)
  assert.equal(cleaned.includes('\uD800'), false)
  assert.equal(cleaned.includes('\uDC00'), false)
  assert.equal(cleaned.includes('\x00'), false)
  assert.ok(cleaned.includes('line2\n\tok'))
  assert.ok(cleaned.includes('\uD83D\uDE80'), 'valid surrogate pair preserved')

  const verboseProse = 'Very long verbose worker note prose '.repeat(40)
  const snapshot = buildWorldGraphSnapshot({
    runId: 'run-retry-400',
    approvedOrigins: [ORIGIN_A, ORIGIN_B],
    exchanges: [],
    endpoints: [
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/events/stream' },
      { origin: ORIGIN_B, method: 'POST', pathTemplate: '/v1/orders/:id/approve' },
    ],
    facts: [
      { id: 'fact-lead-1', origin: ORIGIN_A, kind: 'note', summary: `Lead with dirty\x00prose: ${verboseProse}`, data: { subkind: 'det_lead', route: '/v1/events/stream' } },
      { id: 'fact-plain-1', origin: ORIGIN_A, kind: 'note', summary: `Plain verbose note: ${verboseProse}` },
    ],
    declaredOperations: [
      { origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/events/stream', authRequirement: 'required' },
      { origin: ORIGIN_B, method: 'POST', pathTemplate: '/v1/orders/:id/approve', authRequirement: 'required' },
    ],
  })

  const compacted = compactWorldGraphForRetry(snapshot)
  assert.equal(compacted.facts.length, 1, 'compacted retry strips non-lead plain worker prose notes')
  assert.ok(compacted.facts[0]!.summary.length <= 80, 'remaining lead summary clipped cleanly')
  assert.equal(compacted.declaredOperations?.length, 2, 'structured declaredOperations preserved')

  const msgs = plannerMessages({
    runId: 'run-retry-400',
    goal: 'Verify\x00goal\uD800boundary',
    roundNo: 2,
    snapshot,
    approvedOrigins: [ORIGIN_A, ORIGIN_B],
    profiles: [],
    remainingStepCap: 4,
  }, JSON.stringify({ raw: dirty }), 4)
  assert.ok(!msgs.user.includes('\x00') && !msgs.user.includes('\uD800'))

})

test('Fix 2a: single-route HRC stubs are blocked from multi-trial expansion', () => {
  // Multi-trial expansion skips single-route HRC stubs while expanding genuine high-priority chain steps
  const expansions = planMultiTrialExpansion({
    steps: [
      { id: 'hrc-1', title: 'High-risk route coverage · POST /v1/orders', status: 'ready', priority: 95, dependsOnFactIds: [], dependsOnStepIds: [] },
      { id: 'chain-1', title: 'Cross-origin token pivot -> admin write', status: 'ready', priority: 95, dependsOnFactIds: ['f1'], dependsOnStepIds: [] },
    ],
    concurrency: 6,
    activeAssignments: 0,
    multiTrialEnabled: true,
    highSignalFactIds: new Set(['f1']),
  })
  assert.equal(expansions.some(e => e.step.id === 'hrc-1'), false, 'HRC stub must never fan out into duplicate trials')
  assert.equal(expansions.some(e => e.step.id === 'chain-1'), true, 'non-HRC high-priority chain still expands')
})
