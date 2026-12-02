/**
 * P2 #7 Regression & Unit Tests — provider-stall / retry wait accounting:
 *  1. Pure unit tests for `ProviderStallWaitTracker` (distinguishes retry/backoff and stream
 *     stall timeout waits from active token streaming; live getter includes in-flight backoff).
 *  2. Integration test with a mock retrying provider: `runAgentSession` tracks
 *     `providerStallWaitMs` live via `onSessionReady` and avoids premature rotation.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { ProviderStallWaitTracker, runAgentSession } from '../src/server/runtime/agent/agent-session.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'

function makeTempDir(t: { after(fn: () => void | Promise<void>): void }, prefix = 'kovo-stall-wc-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeProfile(overrides: Partial<ResolvedModelProfile> & {
  id: string
  endpoint: string
  key: string
}): ResolvedModelProfile {
  return {
    name: overrides.id,
    model: 'stall-wc-test-model',
    protocol: 'responses',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 4096,
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...overrides,
  }
}

function sse(events: Array<{ type: string } & Record<string, unknown>>): string {
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('') + 'data: [DONE]\n\n'
}

function responsesToolCallTurn(callId: string, name: string, args: Record<string, unknown>): string {
  const rawArgs = JSON.stringify(args)
  const fcId = `fc_${callId}`
  const item = {
    type: 'function_call',
    id: fcId,
    call_id: callId,
    name,
    arguments: rawArgs,
    status: 'completed',
  }
  return sse([
    { type: 'response.created', response: { id: `resp_${callId}`, status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, arguments: '', status: 'in_progress' } },
    { type: 'response.function_call_arguments.delta', output_index: 0, item_id: fcId, delta: rawArgs },
    { type: 'response.function_call_arguments.done', output_index: 0, item_id: fcId, name, arguments: rawArgs },
    { type: 'response.output_item.done', output_index: 0, item },
    {
      type: 'response.completed',
      response: {
        id: `resp_${callId}`,
        status: 'completed',
        output: [item],
        usage: { input_tokens: 60, output_tokens: 30 },
      },
    },
  ])
}

// ============================================================================
// 3. Pure unit tests: ProviderStallWaitTracker
// ============================================================================

describe('P2 #7.3: ProviderStallWaitTracker accuracy', () => {
  test('accumulates 0ms on healthy turns, captures 429/5xx retry backoff, and isolates stream stall wait', () => {
    let fakeNow = 1_000
    const tracker = new ProviderStallWaitTracker(() => fakeNow)

    // Turn 1: healthy turn (100ms TTFT + 400ms streaming) -> 0ms stall wait.
    tracker.onCallStart()
    fakeNow += 100
    tracker.onStreamActivity()
    fakeNow += 400
    tracker.onStreamActivity()
    tracker.onCallEnd()
    assert.equal(tracker.getProviderStallWaitMs(), 0, 'healthy turn must record 0ms stall wait')

    // Turn 2: HTTP 429 after 50ms -> 350ms backoff -> attempt 2 succeeds after 40ms TTFT + 200ms streaming.
    tracker.onCallStart()
    fakeNow += 50
    tracker.onRetryOrStall('retried')
    // Mid-backoff live check:
    fakeNow += 200
    assert.equal(tracker.getProviderStallWaitMs(), 250, 'live getter must include in-progress retry wait')
    fakeNow += 150
    // Attempt 2 starts in providerPool (flushes failed attempt + 350ms backoff = 400ms)
    tracker.onCallStart()
    assert.equal(tracker.getProviderStallWaitMs(), 400)
    fakeNow += 40
    tracker.onStreamActivity()
    fakeNow += 200
    tracker.onCallEnd()
    assert.equal(tracker.getProviderStallWaitMs(), 400, 'active streaming must not inflate stall wait')

    // Turn 3: Streams actively for 300ms, then hangs 5_000ms until stream stall timeout fires.
    tracker.onCallStart()
    fakeNow += 300
    tracker.onStreamActivity()
    fakeNow += 5_000
    tracker.onRetryOrStall('stalled')
    tracker.onCallEnd()
    assert.equal(tracker.getProviderStallWaitMs(), 5_400, 'stream stall must exclude prior 300ms active streaming')
  })
})

// ============================================================================
// 4. Integration test: live provider stall-wait tracking in runAgentSession
// ============================================================================

describe('P2 #7.4: Integration tests with mock stalled/retrying provider', () => {
  test('runAgentSession tracks providerStallWaitMs live via onSessionReady and avoids premature rotation', async t => {
    const prevLocal = process.env.KOVO_ALLOW_LOCAL_MODEL
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
    t.after(() => {
      if (prevLocal === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prevLocal
    })

    const dir = makeTempDir(t, 'kovo-session-stall-')
    let reqs = 0
    let turns = 0
    const server = createServer((req, res) => {
      req.resume()
      reqs += 1
      if (reqs <= 2) {
        // Two transient 503 responses -> 100ms + 200ms = 300ms backoff wait.
        res.writeHead(503, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: { message: 'upstream temporarily unavailable' } }))
        return
      }
      turns += 1
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      if (turns === 1) {
        setTimeout(() => {
          res.end(responsesToolCallTurn('c_t1', 'derive_evidence', { command: 'echo ok' }))
        }, 100)
        return
      }
      setTimeout(() => {
        res.end(responsesToolCallTurn('c_t2', 'complete_intent', {
          status: 'ruled_out',
          summary: 'Finished cleanly after 503 retries.',
        }))
      }, 100)
    }).listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(async () => {
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    })
    const port = (server.address() as AddressInfo).port

    let liveGetter: (() => number) | undefined
    const stallEvents: Array<{ providerStallWaitMs: number; kind: string }> = []
    const result = await runAgentSession({
      directory: dir,
      sessionId: 'sess-stall-live',
      requestId: 'req-stall-live',
      profiles: [makeProfile({ id: 'p-live', endpoint: `http://127.0.0.1:${port}`, key: 'sk-live-stall-1234' })],
      scenario: 'worker-investigation',
      prompt: 'Run quick check and complete.',
      signal: AbortSignal.timeout(process.env.CI ? 15_000 : 5_000),
      maxTurns: 4,
      wallClockMs: process.env.CI ? 1_200 : 650,
      providerTransportRetryBaseMs: 180,
      onSessionReady: handle => { liveGetter = () => handle.getProviderStallWaitMs() },
      onProviderStallWait: info => stallEvents.push(info),
      handlers: {
        derive_evidence: async () => ({ exitCode: 0, stdout: 'ok', stderr: '' }),
        complete_intent: async c => c,
      },
    })

    assert.equal(result.status, 'completed')
    assert.ok(liveGetter, 'onSessionReady must supply live getProviderStallWaitMs getter')
    assert.ok((result.providerStallWaitMs ?? 0) >= 450, `expected providerStallWaitMs >= 450ms, got ${result.providerStallWaitMs}`)
    assert.equal(liveGetter!(), result.providerStallWaitMs)
    assert.ok(stallEvents.length >= 2, `expected >= 2 stall wait callbacks, got ${stallEvents.length}`)
  })
})
