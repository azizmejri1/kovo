/**
 * Live `createV9TurnDriver` wired to Synth-LLM session endpoints (`/s/<sid>/v1`, `protocol: 'responses'`), so engine
 * suites exercise the REAL provider path (SSE parsing, run-shared circuit, failover, durable usage) instead of an
 * in-process model shortcut. Callers run inside `KOVO_ALLOW_LOCAL_MODEL=1` (loopback model endpoints).
 */
import { randomUUID } from 'node:crypto'
import {
  createV9TurnDriver,
  type V9TurnDriverMetrics,
  type V9TurnTimeoutOverrides,
} from '../../src/server/engine/live-turn-driver.ts'
import type { Option7TurnDriver } from '../../src/server/engine/option7-coordinator.ts'
import type { ResolvedModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import type { SynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'

export interface SynthDriverEvent {
  readonly kind: string
  readonly detail: Readonly<Record<string, unknown>> | undefined
}

export interface SynthTurnDriverOptions {
  readonly runId: string
  readonly server: SynthLlmServer
  /** One `$0` profile per Synth session id, in priority order; the profile id defaults to the session id. */
  readonly sessions: ReadonlyArray<{ readonly sid: string; readonly profileId?: string }>
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  readonly deadlineMs?: number
  readonly signal?: AbortSignal
}

export interface SynthTurnDriver {
  readonly driver: Option7TurnDriver
  readonly metrics: V9TurnDriverMetrics
  readonly events: SynthDriverEvent[]
}

export function synthProfile(
  server: SynthLlmServer,
  sid: string,
  id: string,
  priority: number,
): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint: server.baseUrlFor(sid),
    model: 'kovo-synth',
    protocol: 'responses',
    key: `sk-synth-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

export function createSynthTurnDriver(opts: SynthTurnDriverOptions): SynthTurnDriver {
  const events: SynthDriverEvent[] = []
  const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail?: Record<string, unknown>) => {
      events.push({ kind, detail })
    },
    recordLlmSpend: () => undefined,
  }
  const driver = createV9TurnDriver({
    storage: storage as never,
    signal: opts.signal ?? new AbortController().signal,
    run: {
      id: opts.runId,
      projectId: `project-${opts.runId}`,
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool: opts.sessions.map((s, i) =>
      synthProfile(opts.server, s.sid, s.profileId ?? s.sid, 100 - i),
    ),
    secrets: [],
    metrics,
    deadlineMs: opts.deadlineMs ?? Date.now() + 60_000,
    ...(opts.turnTimeouts ? { turnTimeouts: opts.turnTimeouts } : {}),
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  return { driver, metrics, events }
}
