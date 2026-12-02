/**
 * Regression suite for Stream G (`agents/fix-planner-400-and-hrc-flood`):
 *   1a. `x-opencode-session` fallback (internal benchmark `ProviderTransportHook`, registered from
 *       `scripts/lib/benchmark-provider-hooks.ts`) & redacted HTTP 400 diagnostic preservation in `provider.ts`.
 *   1b. Planner `sessionId` affinity, lone-surrogate/control-char sanitization, and resilient
 *       compacted-context HTTP 400 retry (with pool failover) in `llm-planner.ts`.
 *   2a. Single-route HRC (`High-risk route coverage`) flood capping (`<= 14`) & multi-trial exclusion.
 *   2b. Stalled-planner Grey-Box coverage synthesis fallback on `planner_parse_failed` or `addedCount=0`
 *       when `ready=0` and `<75%` wall elapsed (cooldown-bounded, strictly 0% under `--no-llm` / white-box).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test, { type TestContext } from 'node:test'
import { registerBenchmarkProviderHooks } from '../scripts/lib/benchmark-provider-hooks.ts'
import { buildWorldGraphSnapshot } from '../src/server/discovery/graph/world-graph.ts'
import {
  compactWorldGraphForRetry,
  plannerMessages,
  planWithWorldGraph,
  sanitizePlannerText,
} from '../src/server/llm-planner.ts'
import {
  planMultiTrialExpansion,
  promoteDeferredCodeAuditSuspects,
} from '../src/server/orchestration/assignments/exec-dispatch.ts'
import {
  capGreyBoxHrcStubFlood,
  GREYBOX_COVERAGE_FALLBACK_COOLDOWN_MS,
  isSingleRouteHrcStub,
  MAX_GREYBOX_HRC_STUBS,
  synthesizeGreyBoxStalledPlannerFallback,
} from '../src/server/orchestration/planner/greybox-coverage.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { provider, providerPool } from '../src/server/runtime/llm/provider.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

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

async function startLocalMockChatServer(
  t: TestContext,
  handler: (reqInfo: { headers: Record<string, string | string[] | undefined>; body: Record<string, unknown>; callIdx: number }) => { status?: number; jsonError?: unknown; text?: string },
) {
  const calls: Array<{ headers: Record<string, string | string[] | undefined>; body: Record<string, unknown> }> = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, unknown>
      const callIdx = calls.length
      calls.push({ headers: req.headers, body })
      const reply = handler({ headers: req.headers, body, callIdx })
      if (reply.status && reply.status >= 400) {
        res.writeHead(reply.status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(reply.jsonError ?? { error: { message: 'bad request' } }))
        return
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(chatSse(reply.text ?? '{}'))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const addr = server.address() as { port: number }
  t.after(() => { server.close() })
  return { endpoint: `http://127.0.0.1:${addr.port}/v1`, calls }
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

test('Fix 1b: llm-planner sanitizes lone surrogates/control bytes, sends sessionId, and retries HTTP 400 with compacted snapshot + pool failover', async (t: TestContext) => {
  const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  t.after(() => {
    if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
  })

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

  // Primary returns HTTP 400 -> retry routes to secondary healthy profile with compacted snapshot & succeeds!
  const primarySrv = await startLocalMockChatServer(t, () => ({
    status: 400,
    jsonError: { error: { type: 'invalid_request_error', message: 'Upstream rejected verbose Round-2 payload' } },
  }))
  const secondarySrv = await startLocalMockChatServer(t, () => ({
    text: JSON.stringify({
      summary: 'Recovered on compacted retry.',
      done: false,
      cancelStepIds: [],
      newSteps: [{
        title: 'Cross-origin stream to order approval chain',
        hypothesis: 'Verify GET /v1/events/stream -> POST /v1/orders/:id/approve boundary.',
        category: 'broken-access-control',
        priority: 90,
        origins: [ORIGIN_A, ORIGIN_B],
        skills: ['multihop-chains'],
        stepKind: 'multi_hop_chain',
        chainHops: [
          { hop: 1, origin: ORIGIN_A, method: 'GET', endpoint: '/v1/events/stream' },
          { hop: 2, origin: ORIGIN_B, method: 'POST', endpoint: '/v1/orders/:id/approve' },
        ],
        terminalVulnClass: 'cross_origin_privilege_chain',
      }],
    }),
  }))

  const plan = await planWithWorldGraph({
    runId: 'run-retry-400',
    goal: 'Verify cross-service authorization boundaries',
    roundNo: 2,
    snapshot,
    approvedOrigins: [ORIGIN_A, ORIGIN_B],
    profiles: [
      mockProfile(primarySrv.endpoint, { id: 'p-primary', priority: 300 }),
      mockProfile(secondarySrv.endpoint, { id: 'p-secondary', priority: 100 }),
    ],
    remainingStepCap: 4,
  })
  assert.equal(plan.parseError, null, 'HTTP 400 compacted retry must recover cleanly')
  assert.equal(plan.providerCalls, 2)
  assert.equal(plan.newSteps.length, 1)
  assert.equal(primarySrv.calls.length, 1)
  assert.equal(secondarySrv.calls.length, 1)
  assert.equal(primarySrv.calls[0]!.headers['x-session-id'], 'chain-planner:run-retry-400')
  assert.equal(secondarySrv.calls[0]!.headers['x-session-id'], 'chain-planner:run-retry-400:compact')
  assert.ok(
    JSON.stringify(secondarySrv.calls[0]!.body).length < JSON.stringify(primarySrv.calls[0]!.body).length,
    'retry payload must be strictly compacted compared to primary attempt',
  )

  // Single-profile pool also retries once with compacted payload and recovers when server accepts retry
  const singleSrv = await startLocalMockChatServer(t, ({ callIdx }) => (
    callIdx === 0
      ? { status: 400, jsonError: { error: { message: '400 Bad Request on oversized context' } } }
      : { text: JSON.stringify({ summary: 'Recovered single-profile retry.', done: false, cancelStepIds: [], newSteps: [] }) }
  ))
  const singlePlan = await planWithWorldGraph({
    runId: 'run-single-400',
    goal: 'Verify boundaries',
    roundNo: 3,
    snapshot,
    approvedOrigins: [ORIGIN_A],
    profiles: [mockProfile(singleSrv.endpoint, { id: 'p-only', priority: 200 })],
    remainingStepCap: 4,
  })
  assert.equal(singlePlan.parseError, null)
  assert.equal(singlePlan.providerCalls, 2)
  assert.equal(singleSrv.calls.length, 2)
})

test('Fix 2a: single-route HRC flood cap limits Grey-Box LLM runs to <= 14 HRC stubs (0% under --no-llm/white-box) and blocks HRC multi-trial expansion', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_A, ORIGIN_B], tier: 2 })
  const assetA = run.candidates[0]!

  // Seed 24 HRC stubs: 4 already complete/running + 14 queued base stubs + 6 queued continuations
  for (let i = 0; i < 4; i += 1) {
    const s = storage.addChainStep(run, {
      title: `High-risk route coverage · POST /v1/items/${i}`,
      hypothesis: `Single-route coverage check ${i}`,
      category: 'broken-access-control',
      priority: 70,
      targetAssetIds: [assetA.id],
      skills: ['false-positive-elimination'],
      sourceOrigins: [ORIGIN_A],
    })
    storage.updateChainStep(s.id, { status: i < 2 ? 'complete' : 'running' })
  }
  for (let i = 4; i < 18; i += 1) {
    storage.addChainStep(run, {
      title: `High-risk route coverage · POST /v1/routes/${i}`,
      hypothesis: `Single-route coverage check ${i}`,
      category: 'broken-access-control',
      priority: 70,
      targetAssetIds: [assetA.id],
      skills: ['false-positive-elimination'],
      sourceOrigins: [ORIGIN_A],
    })
  }
  for (let i = 0; i < 6; i += 1) {
    storage.addChainStep(run, {
      title: `High-risk route coverage · POST /v1/items/${i} [continuation #1]`,
      hypothesis: `HRC continuation ${i}`,
      category: 'broken-access-control',
      priority: 95,
      targetAssetIds: [assetA.id],
      skills: ['false-positive-elimination', 'chain_continuation:1'],
      sourceOrigins: [ORIGIN_A],
    })
  }
  // Add a real multi-hop chain step that must NEVER be canceled by the HRC cap
  const chainStep = storage.addChainStep(run, {
    title: 'Grey-box cross-origin 3-hop chain · events -> token -> approve',
    hypothesis: 'End-to-end multi-hop chain',
    category: 'broken-access-control',
    priority: 90,
    targetAssetIds: [assetA.id],
    skills: ['multihop-chains', 'chain-primitives'],
    sourceOrigins: [ORIGIN_A, ORIGIN_B],
  })

  // Strictly 0% effect under --no-llm, capabilityTier=0, and white-box
  assert.equal(capGreyBoxHrcStubFlood(storage, run, { noLlm: true, hasLlmProfile: true }).canceledStepIds.length, 0)
  assert.equal(capGreyBoxHrcStubFlood(storage, run, { capabilityTier: 0, hasLlmProfile: true }).canceledStepIds.length, 0)
  assert.equal(capGreyBoxHrcStubFlood(storage, run, { sourceMounted: true, hasLlmProfile: true }).canceledStepIds.length, 0)

  // Grey-Box LLM tick caps total non-canceled HRC stubs to MAX_GREYBOX_HRC_STUBS (14)
  promoteDeferredCodeAuditSuspects(storage, run, { activeAssignments: 2, configuredConcurrency: 12, hasLlmProfile: true })
  const allSteps = storage.listChainSteps(run.id, run.goalRevision)
  const activeHrc = allSteps.filter(s => s.status !== 'canceled' && isSingleRouteHrcStub(s))
  const canceledHrc = allSteps.filter(s => s.status === 'canceled' && isSingleRouteHrcStub(s))
  assert.equal(activeHrc.length, MAX_GREYBOX_HRC_STUBS, 'non-canceled HRC stubs capped at 14')
  assert.equal(canceledHrc.length, 10, '10 excess queued HRC stubs canceled')
  assert.equal(activeHrc.filter(s => s.status === 'complete' || s.status === 'running').length, 4, 'already-dispatched HRC stubs never canceled')
  assert.equal(activeHrc.filter(s => s.title.includes('[continuation #1]')).length, 0, 'HRC continuations canceled ahead of base HRC stubs')
  assert.equal(allSteps.find(s => s.id === chainStep.id)?.status, 'ready', 'multi-hop chain step preserved')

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

test('Fix 2b: stalled-planner coverage fallback synthesizes multi-hop chains on parseError or zero new steps with ready=0 and <75% wall budget (cooldown-gated, 0% --no-llm)', async (t: TestContext) => {
  const { storage } = makeStore(t)
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN_A, ORIGIN_B], tier: 2 })
  const maxDurationMs = 20 * 60_000
  const baseNow = run.createdAt + 120_000 // 10% wall elapsed

  // Register uncovered OpenAPI endpoints across two sibling origins (enough surfaces for two waves)
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_A, method: 'GET', pathTemplate: '/v1/events/stream', source: 'openapi', riskScore: 80 })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_A, method: 'POST', pathTemplate: '/v1/tokens/exchange', source: 'openapi', riskScore: 85 })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_A, method: 'POST', pathTemplate: '/v1/invites/redeem', source: 'openapi', riskScore: 84 })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_B, method: 'POST', pathTemplate: '/v1/orders/:id/approve', source: 'openapi', riskScore: 90 })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_B, method: 'GET', pathTemplate: '/v1/exports/:id/download', source: 'openapi', riskScore: 82 })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_B, method: 'PATCH', pathTemplate: '/v1/billing/plans/:id', source: 'openapi', riskScore: 88 })
  // Non-archetype surfaces: route-archetype steps seeded on the same tick legitimately consume archetype-shaped coverage.
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_A, method: 'PUT', pathTemplate: '/v1/webhooks/:id', source: 'openapi', riskScore: 81 })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_B, method: 'POST', pathTemplate: '/v1/members/:id/roles', source: 'openapi', riskScore: 83 })
  storage.upsertEndpoint({ runId: run.id, origin: ORIGIN_B, method: 'GET', pathTemplate: '/v1/reports/:id', source: 'openapi', riskScore: 79 })

  // Before any planner round has stalled -> must NOT fire
  assert.deepEqual(
    synthesizeGreyBoxStalledPlannerFallback(storage, run, { hasLlmProfile: true, maxDurationMs, nowMs: baseNow }),
    [],
    'no fallback synthesis before a stalled planner round',
  )

  // Simulate Round-2 planner_parse_failed (HTTP 400) while ready=0
  storage.event(run.id, 'planner_parse_failed', 'Planner response failed provider parsing on round 2: HTTP 400', { roundNo: 2, stage: 'provider' })
  storage.event(run.id, 'planner.round', 'Planner round 2: added 0 steps.', { roundNo: 2, addedCount: 0, done: false })

  // Strictly 0% under --no-llm, capabilityTier=0, white-box, and >=75% wall elapsed
  assert.deepEqual(synthesizeGreyBoxStalledPlannerFallback(storage, run, { noLlm: true, hasLlmProfile: true, maxDurationMs, nowMs: baseNow }), [])
  assert.deepEqual(synthesizeGreyBoxStalledPlannerFallback(storage, run, { capabilityTier: 0, hasLlmProfile: true, maxDurationMs, nowMs: baseNow }), [])
  assert.deepEqual(synthesizeGreyBoxStalledPlannerFallback(storage, run, { sourceMounted: true, hasLlmProfile: true, maxDurationMs, nowMs: baseNow }), [])
  assert.deepEqual(
    synthesizeGreyBoxStalledPlannerFallback(storage, run, { hasLlmProfile: true, maxDurationMs, nowMs: run.createdAt + Math.floor(maxDurationMs * 0.8) }),
    [],
    'must not synthesize once >=75% of wall budget has elapsed',
  )

  // Fires cleanly via promoteDeferredCodeAuditSuspects when ready=0 and <75% wall elapsed!
  // The same tick also seeds budgeted route-archetype / capability fan-out steps (never starved); isolate the stalled-planner synthesis.
  const tick1 = promoteDeferredCodeAuditSuspects(storage, run, {
    activeAssignments: 0,
    configuredConcurrency: 8,
    hasLlmProfile: true,
    maxDurationMs,
    nowMs: baseNow,
  })
  const wave1 = tick1.filter(s => !/\[(?:gb_archetype|cap_fanout):/.test(s.hypothesis))
  assert.ok(wave1.length >= 1 && wave1.length <= 3, `expected 1-3 synthesized multi-hop chains, got ${wave1.length}`)
  assert.ok(wave1.every(s => s.skills.includes('multihop-chains') && !isSingleRouteHrcStub(s)), 'synthesizes multi-hop chains, not HRC stubs')

  // Mark synthesized steps complete so ready=0 again, then verify cooldown blocks immediate re-spam
  for (const s of tick1) storage.updateChainStep(s.id, { status: 'complete' })
  const withinCooldown = promoteDeferredCodeAuditSuspects(storage, run, {
    activeAssignments: 0,
    configuredConcurrency: 8,
    hasLlmProfile: true,
    maxDurationMs,
    nowMs: baseNow + 5_000,
  })
  assert.equal(withinCooldown.length, 0, 'cooldown prevents spamming coverage synthesis fallback')

  // Simulate Round-3 zero_new_steps after cooldown expires -> synthesizes next deduplicated wave
  storage.event(run.id, 'planner.round', 'Planner round 3: added 0 steps.', { roundNo: 3, addedCount: 0, done: false })
  const wave2 = promoteDeferredCodeAuditSuspects(storage, run, {
    activeAssignments: 0,
    configuredConcurrency: 8,
    hasLlmProfile: true,
    maxDurationMs,
    nowMs: baseNow + GREYBOX_COVERAGE_FALLBACK_COOLDOWN_MS + 1_000,
  })
  assert.ok(wave2.length >= 1, 'synthesizes next deduplicated wave on zero_new_steps after cooldown')
  const wave1Titles = new Set(wave1.map(s => s.title))
  assert.ok(wave2.every(s => !wave1Titles.has(s.title)), 'wave2 chains are deduplicated against wave1')
})
