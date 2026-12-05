/**
 * Synth-LLM turn-seam locks over the REAL `/v1/responses` SSE provider path (live `createV9TurnDriver`):
 *
 *   B2 (sibling liveness): a healthy sibling that is actively slow-dripping SSE frames is never preempted when another
 *      turn on the same profile trips a first-event stall (`attempt.live` flips on the first upstream frame, before
 *      the sanitized stream's end-of-turn buffering).
 *   B1 (E3 truncated JSON): an L2 `response.incomplete` truncated tool-argument stream reaches the host as a structured
 *      `TOOL_ARGS_MALFORMED` refusal (never silent `{}` args, never a wire send).
 *   B3 (mid-turn unwind): a run stop (`BudgetExceededError`) unwinding a branch turn mid-execution still flushes that
 *      durable transcript turn, every unexecuted call recorded (`turnsUsed > 0 => durableTranscriptTurns >= turnsUsed`).
 */
import assert from 'node:assert/strict'
import test, { after } from 'node:test'
import { createSynthLlmServer, type SynthPolicy } from '../../scripts/lib/synth-llm/index.ts'
import { settle } from '../../scripts/lib/synth-llm/policies.ts'
import { malformedToolArgsSummary } from '../../src/server/engine/tools/index.ts'
import type { Option7TurnRecord } from '../../src/server/engine/live-transcript-writer.ts'
import {
  runOption7V9Engine,
  type Option7TurnRequest,
} from '../../src/server/engine/option7-coordinator.ts'
import type { GridPrincipal, GridRoute } from '../../src/server/engine/proxy-grid.ts'
import { createSynthTurnDriver } from '../helpers/synth-turn-driver.ts'
import { withEnv } from '../helpers/with-env.ts'

const env = withEnv({
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_OFFLINE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const COMPLETE = { name: 'complete', arguments: { summary: 'settled' } }

function turnReq(assetId: string): Option7TurnRequest {
  return {
    asset: { assetId, title: assetId, score: 50, routes: [], invariants: [], signals: [] } as never,
    branchId: `b_${assetId}`,
    turn: 1,
    toolNames: ['http_send', 'complete'],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  }
}

test('B2: slow-drip siblings stream to completion while a sibling stalls on the same profile (zero false preemptions)', async () => {
  const stallAttempts = { n: 0 }
  const policy: SynthPolicy = {
    id: 'scripted',
    plan(view) {
      if (view.sessionKey.includes('asset_stall') && ++stallAttempts.n === 1) {
        return {
          kind: 'tool_calls',
          calls: [COMPLETE],
          label: 'stall',
          faults: { http: { kind: 'ttfb_stall', ms: 5_000 } },
        }
      }
      if (view.sessionKey.includes('asset_drip')) {
        return {
          kind: 'tool_calls',
          calls: [COMPLETE],
          label: 'drip',
          faults: { sse: { kind: 'idle_stall', ms: 1_600 } },
        }
      }
      return { kind: 'tool_calls', calls: [COMPLETE], label: 'healthy' }
    },
  }
  const server = await createSynthLlmServer()
  try {
    server.registerSession('shared', { policy, seed: 2 })
    const { driver, events } = createSynthTurnDriver({
      runId: 'run_synth_b2_sibling_liveness',
      server,
      sessions: [{ sid: 'shared' }],
      // The stall trip must land inside the drips' idle window with margin for event-loop starvation on a loaded
      // gate host (a >trip-ms stall runs the trip timer before the poll phase delivers the drips' first frames).
      turnTimeouts: { firstEventTimeoutMs: 800, idleTimeoutMs: 2_500, totalTimeoutMs: 5_000 },
    })
    const drips = ['asset_drip_1', 'asset_drip_2', 'asset_drip_3']
    const started = Date.now()
    const [stall, ...dripResults] = await Promise.all([
      driver(turnReq('asset_stall')),
      ...drips.map(id => driver(turnReq(id))),
    ])
    const failovers = events.filter(e => e.kind === 'v9.option7.provider_failover')
    const stallTripped = failovers.some(
      e => e.detail?.assetId === 'asset_stall' && e.detail.failureKind === 'stall_timeout',
    )
    const falsePreemptions = failovers.filter(
      e =>
        String(e.detail?.assetId).startsWith('asset_drip') &&
        e.detail?.preemptedBySiblingStall === true,
    ).length
    const liveSiblingStreamsCompletedUnderStall = dripResults.filter(
      (actions, i) =>
        actions[0]?.tool === 'complete' && !failovers.some(e => e.detail?.assetId === drips[i]),
    ).length
    const diag = JSON.stringify({
      falsePreemptions,
      liveSiblingStreamsCompletedUnderStall,
      failovers: failovers.map(e => e.detail),
      ms: Date.now() - started,
    })
    assert.ok(stallTripped, `the stalled sibling must trip a first-event stall: ${diag}`)
    assert.equal(stall[0]?.tool, 'complete', `the stalled turn fails over and settles: ${diag}`)
    assert.equal(falsePreemptions, 0, `an actively streaming sibling is never preempted: ${diag}`)
    assert.ok(liveSiblingStreamsCompletedUnderStall > 0, diag)
    assert.equal(liveSiblingStreamsCompletedUnderStall, drips.length, diag)
    assert.ok(server.getTelemetry('shared').sseStreamsCompleted >= drips.length + 1, diag)
  } finally {
    await server.close()
  }
})

test('B1: an L2 truncated-JSON SSE fault (E3) surfaces as a structured TOOL_ARGS_MALFORMED refusal', async () => {
  const server = await createSynthLlmServer()
  try {
    const call = {
      name: 'http_send',
      arguments: {
        principalId: 'org-a:member',
        origin: 'http://127.0.0.1:4591',
        method: 'GET',
        path: '/api/orders/1',
      },
    }
    server.registerSession('e3', {
      seed: 1,
      policy: {
        id: 'scripted',
        plan: () => ({
          kind: 'tool_calls',
          calls: [call],
          label: 'e3',
          faults: { sse: { kind: 'incomplete_truncated' } },
        }),
      },
    })
    const { driver } = createSynthTurnDriver({
      runId: 'run_synth_b1_truncated_args',
      server,
      sessions: [{ sid: 'e3' }],
    })
    const actions = await driver(turnReq('asset_e3'))
    assert.equal(actions.length, 1)
    assert.equal(actions[0]!.tool, 'http_send')
    const summary = JSON.parse(String(malformedToolArgsSummary(actions[0]!))) as Record<
      string,
      unknown
    >
    assert.equal(summary.errorCode, 'TOOL_ARGS_MALFORMED')
    assert.equal(summary.wireSent, false)
    assert.equal(server.getTelemetry('e3').faultsByKind['sse:incomplete_truncated'], 1)
  } finally {
    await server.close()
  }
})

const ORIGIN = 'http://127.0.0.1:4590'
const ROUTES: GridRoute[] = [
  {
    routeKey: `${ORIGIN} GET /api/orders/:id`,
    origin: ORIGIN,
    method: 'GET',
    pathTemplate: '/api/orders/:id',
    authSchemes: ['cookie'],
    isMutation: false,
    isAuthInfra: false,
    authoritative: true,
  },
]
const PRINCIPALS: GridPrincipal[] = [
  {
    id: 'org-a:member',
    tenantId: 'org-a',
    role: 'member',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
  {
    id: 'org-b:member',
    tenantId: 'org-b',
    role: 'member',
    privilegeTier: 'low',
    authState: 'active',
    multiTenant: false,
  },
]

test('B3: a run stop unwinding a branch turn mid-execution still flushes the durable turn (every call recorded)', async () => {
  const send = (path: string) => ({
    name: 'http_send',
    arguments: { principalId: 'org-a:member', origin: ORIGIN, method: 'GET', path },
  })
  const policy: SynthPolicy = {
    id: 'scripted',
    plan(view) {
      if (!view.toolNames.includes('http_send') || view.conversationTurn > 0)
        return settle(view, 'settle')
      return {
        kind: 'tool_calls',
        calls: [send('/api/orders/1'), send('/api/orders/2'), COMPLETE],
        label: 'three-calls',
      }
    },
  }
  const server = await createSynthLlmServer()
  try {
    server.registerSession('b3', { policy, seed: 3 })
    const { driver } = createSynthTurnDriver({
      runId: 'run_synth_b3_midturn_unwind',
      server,
      sessions: [{ sid: 'b3' }],
    })
    const records: Option7TurnRecord[] = []
    let wireSends = 0
    const outcome = await runOption7V9Engine({
      runId: 'run_synth_b3_midturn_unwind',
      routes: ROUTES,
      principals: PRINCIPALS,
      allowedOrigins: [ORIGIN],
      assetConcurrency: 1,
      maxAssets: 1,
      maxTurnsPerBranch: 3,
      leadMarketEnabled: false,
      matrixSweepEnabled: false,
      worldBuilderEnabled: false,
      turnDriver: driver,
      transport: async () => {
        wireSends += 1
        throw Object.assign(new Error('The run request budget was reached.'), {
          name: 'BudgetExceededError',
        })
      },
      verifier: async () => ({ verified: false, reason: 'control and variant identical' }),
      onTurn: record => {
        records.push(record)
      },
    }).then(
      r => ({ ok: true as const, turnsExecuted: r.turnsExecuted }),
      (err: unknown) => ({ ok: false as const, err }),
    )
    const turnsUsed = server.getTelemetry('b3').requests
    const diag = JSON.stringify({
      outcome: outcome.ok ? outcome : String(outcome.err),
      wireSends,
      turnsUsed,
      records: records.map(r => r.entries.map(e => e.tool)),
    })
    assert.equal(wireSends, 1, `the first http_send unwinds the turn: ${diag}`)
    assert.ok(turnsUsed > 0, diag)
    assert.ok(
      records.length >= turnsUsed,
      `turnsUsed > 0 => durableTranscriptTurns >= turnsUsed: ${diag}`,
    )
    const unwound = records.find(r => r.entries.some(e => e.result.includes('TURN_UNWOUND')))
    assert.ok(unwound, `the unwound turn reaches the durable transcript: ${diag}`)
    assert.deepEqual(
      unwound.entries.map(e => e.tool),
      ['http_send', 'http_send', 'complete'],
      diag,
    )
    assert.ok(
      unwound.entries.every(e => e.isError === true),
      `unexecuted calls are recorded as not completed, never success: ${diag}`,
    )
  } finally {
    await server.close()
  }
})
