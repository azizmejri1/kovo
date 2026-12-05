/**
 * Provider failover: one-shot planner failures feed the shared run circuit, and a queued backup profile shortens
 * the first-byte / idle switch window.
 *
 * Forensic class (`twenty-c2` kovo.sqlite): 41/41 failovers carried `oneShotPlannerIsolated: true`, so planner
 * stalls never reached `circuitRouter.recordFailure` and 35 later turns each hung ~57s on the same stalled provider
 * (reasoning-tier 60s idle watchdog) before failing over. Guards:
 *   - only `context_overflow` (prompt-size, not provider health) stays isolated on planner turns;
 *   - planner `stall_timeout` / `rate_limited` trip the breaker so later turns skip the profile in 0 requests;
 *   - `hasBackup` caps default first-event (15s, planner 20s) and idle (25s) windows; the last candidate and
 *     explicit overrides keep their windows.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import {
  createV9TurnDriver,
  isOneShotPlannerRequest,
  resolveV9TurnTimeouts,
} from '../src/server/engine/live-turn-driver.ts'
import type { Option7TurnRequest } from '../src/server/engine/option7-coordinator.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import {
  FAILOVER_FIRST_EVENT_SWITCH_MS,
  FAILOVER_IDLE_SWITCH_MS,
  FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS,
  REASONING_NO_TOKEN_WATCHDOG_MS,
} from '../src/server/provider-runtime-policy.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { createMockResponsesServer, type MockReply } from './sim/mock-provider.ts'
import { withEnv } from './helpers/with-env.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-provider-failover-ttfb-'))
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

function profile(
  id: string,
  endpoint: string,
  priority: number,
  thinkingLevel: ResolvedModelProfile['thinkingLevel'] = 'off',
): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint,
    model: `${id}-model`,
    protocol: 'responses',
    key: `sk-${id}-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel,
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

// ---------------------------------------------------------------------------------------------
// Fast first-byte / idle switch windows
// ---------------------------------------------------------------------------------------------

test('hasBackup caps default first-event/idle windows; the last candidate keeps the full policy window', () => {
  const reasoning = profile('reasoning-fixture', 'http://127.0.0.1:9/v1', 400, 'high')
  const last = resolveV9TurnTimeouts(reasoning, 600_000, undefined, { role: 'reasoning' })
  assert.equal(
    last.firstEventTimeoutMs,
    REASONING_NO_TOKEN_WATCHDOG_MS,
    'last candidate keeps the full reasoning watchdog',
  )
  assert.equal(last.idleTimeoutMs, REASONING_NO_TOKEN_WATCHDOG_MS)

  const fast = resolveV9TurnTimeouts(reasoning, 600_000, undefined, {
    role: 'reasoning',
    hasBackup: true,
  })
  assert.equal(fast.firstEventTimeoutMs, FAILOVER_FIRST_EVENT_SWITCH_MS)
  assert.equal(fast.idleTimeoutMs, FAILOVER_IDLE_SWITCH_MS)
  assert.equal(
    fast.totalTimeoutMs,
    last.totalTimeoutMs,
    'the total turn window is not shortened by a queued backup',
  )

  const plannerLast = resolveV9TurnTimeouts(reasoning, 600_000, undefined, {
    isOneShotPlanner: true,
  })
  const plannerFast = resolveV9TurnTimeouts(reasoning, 600_000, undefined, {
    isOneShotPlanner: true,
    hasBackup: true,
  })
  assert.ok(plannerLast.firstEventTimeoutMs > FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS)
  assert.equal(plannerFast.firstEventTimeoutMs, FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS)
  assert.equal(plannerFast.idleTimeoutMs, FAILOVER_IDLE_SWITCH_MS)
  assert.equal(plannerFast.totalTimeoutMs, plannerLast.totalTimeoutMs)

  const nonReasoning = profile('fast-fixture', 'http://127.0.0.1:9/v1', 400)
  const nr = resolveV9TurnTimeouts(nonReasoning, 600_000, undefined, { hasBackup: true })
  assert.equal(nr.firstEventTimeoutMs, FAILOVER_FIRST_EVENT_SWITCH_MS)
  assert.ok(nr.idleTimeoutMs <= FAILOVER_IDLE_SWITCH_MS)
})

test('explicit overrides win over the fast switch window, and the remaining run window still clamps', () => {
  const p = profile('override-fixture', 'http://127.0.0.1:9/v1', 400, 'high')
  const larger = resolveV9TurnTimeouts(
    p,
    600_000,
    { firstEventTimeoutMs: 40_000, idleTimeoutMs: 50_000 },
    { hasBackup: true },
  )
  assert.equal(larger.firstEventTimeoutMs, 40_000)
  assert.equal(larger.idleTimeoutMs, 50_000)
  const smaller = resolveV9TurnTimeouts(
    p,
    600_000,
    { firstEventTimeoutMs: 5_000 },
    { isOneShotPlanner: true, hasBackup: true },
  )
  assert.equal(smaller.firstEventTimeoutMs, 5_000)
  const clamped = resolveV9TurnTimeouts(p, 3_000, undefined, { hasBackup: true })
  assert.equal(clamped.firstEventTimeoutMs, 3_000)
  assert.equal(clamped.idleTimeoutMs, 3_000)
})

// ---------------------------------------------------------------------------------------------
// One-shot planner failures feed the shared run circuit (live loopback driver)
// ---------------------------------------------------------------------------------------------

type Upstream = { baseUrl: string; calls: () => number; close: () => Promise<void> }

/** `null` reply => accept the request and never send a byte (pure first-event stall). */
async function startUpstream(reply: null | { status: number; body: unknown }): Promise<Upstream> {
  let calls = 0
  const open = new Set<ServerResponse>()
  const server = createServer((req, res) => {
    calls += 1
    open.add(res)
    res.on('close', () => open.delete(res))
    req.resume()
    if (!reply) return
    res.writeHead(reply.status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(reply.body))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`,
    calls: () => calls,
    close: async () => {
      for (const r of open) {
        try {
          r.destroy()
        } catch {
          /* ignore */
        }
      }
      server.closeAllConnections?.()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

async function startHealthy(): Promise<Upstream> {
  let calls = 0
  const server = await createMockResponsesServer({
    strategy: (): MockReply => {
      calls += 1
      return {
        kind: 'tool_calls',
        calls: [{ name: 'complete', arguments: { summary: `ok ${calls}` } }],
      }
    },
  })
  return { baseUrl: server.baseUrl, calls: () => calls, close: () => server.close() }
}

type RecordedEvent = { kind: string; detail: Record<string, unknown> | undefined }

function makeDriver(runId: string, pool: readonly ResolvedModelProfile[], events: RecordedEvent[]) {
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail?: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
    recordLlmSpend: () => undefined,
  }
  return createV9TurnDriver({
    storage: storage as never,
    signal: new AbortController().signal,
    run: {
      id: runId,
      projectId: 'project-failover-ttfb',
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    deadlineMs: Date.now() + 30_000,
    turnTimeouts: { firstEventTimeoutMs: 300, idleTimeoutMs: 300, totalTimeoutMs: 1_500 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
}

function turn(assetId: string, toolNames: readonly string[]): Option7TurnRequest {
  return {
    asset: { assetId, title: assetId, score: 50, routes: [], invariants: [], signals: [] } as never,
    branchId: `b_${assetId}`,
    turn: 1,
    toolNames: [...toolNames],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  } as Option7TurnRequest
}

// C17 retired the LLM planner/specialist assets: `isOneShotPlannerRequest` now keys on an empty tool surface only
// (host one-shot turns), while every normal turn is a swarm worker turn on the shared `asset_swarm` asset.
const plannerTurn = (): Option7TurnRequest => turn('asset_swarm', [])
const normalTurn = (): Option7TurnRequest =>
  turn('asset_swarm', ['http_send', 'verify_finding', 'complete'])

async function plannerFailureCase(primaryReply: null | { status: number; body: unknown }): Promise<{
  events: RecordedEvent[]
  state: string
  primaryCallsAfterNormalTurn: number
  primaryCallsAfterPlanner: number
}> {
  const primary = await startUpstream(primaryReply)
  const backup = await startHealthy()
  const runId = `run-failover-ttfb-${randomUUID()}`
  const events: RecordedEvent[] = []
  assert.equal(
    isOneShotPlannerRequest(plannerTurn()),
    true,
    'the empty-tool turn is the C17 one-shot turn kind',
  )
  assert.equal(
    isOneShotPlannerRequest(normalTurn()),
    false,
    'a swarm worker turn is never one-shot',
  )
  try {
    const driver = makeDriver(
      runId,
      [
        profile('openscale-fixture', primary.baseUrl, 400),
        profile('azure-fixture', backup.baseUrl, 300),
      ],
      events,
    )
    const plannerActions = await driver(plannerTurn())
    assert.equal(plannerActions[0]?.tool, 'complete', 'the planner turn fails over to the backup')
    const primaryCallsAfterPlanner = primary.calls()
    const state = runProviderCircuit(runId).getProviderState('openscale-fixture')
    const normalActions = await driver(normalTurn())
    assert.equal(normalActions[0]?.tool, 'complete')
    return { events, state, primaryCallsAfterPlanner, primaryCallsAfterNormalTurn: primary.calls() }
  } finally {
    runAllRunDisposers(runId)
    await primary.close()
    await backup.close()
  }
}

test('planner stall_timeout trips the shared circuit: the next normal turn skips the stalled provider in 0 requests', async () => {
  const r = await plannerFailureCase(null)
  assert.equal(r.state, 'OPEN', 'a planner stall is provider-health evidence')
  assert.equal(
    r.primaryCallsAfterNormalTurn,
    r.primaryCallsAfterPlanner,
    'the stalled provider receives no further turns',
  )
  const failover = r.events.find(e => e.kind === 'v9.option7.provider_failover')
  assert.equal(failover?.detail?.failureKind, 'stall_timeout')
  assert.notEqual(failover?.detail?.oneShotPlannerIsolated, true)
})

test('planner rate_limited trips the shared circuit', async () => {
  const r = await plannerFailureCase({
    status: 429,
    body: { error: { message: 'rate limit reached', type: 'rate_limit_error' } },
  })
  assert.equal(r.state, 'OPEN')
  assert.equal(r.primaryCallsAfterNormalTurn, r.primaryCallsAfterPlanner)
  const failover = r.events.find(e => e.kind === 'v9.option7.provider_failover')
  assert.equal(failover?.detail?.failureKind, 'rate_limited')
  assert.notEqual(failover?.detail?.oneShotPlannerIsolated, true)
})

test('planner context_overflow stays isolated: the primary is still routed normal turns', async () => {
  const r = await plannerFailureCase({
    status: 400,
    body: {
      error: { message: 'maximum context length exceeded', code: 'context_length_exceeded' },
    },
  })
  assert.equal(r.state, 'CLOSED', 'a prompt-size rejection is not provider-health evidence')
  assert.equal(
    r.primaryCallsAfterNormalTurn,
    r.primaryCallsAfterPlanner + 1,
    'the primary is still routed the next normal turn',
  )
  const failover = r.events.find(e => e.kind === 'v9.option7.provider_failover')
  assert.equal(failover?.detail?.failureKind, 'context_overflow')
  assert.equal(failover?.detail?.oneShotPlannerIsolated, true)
})
